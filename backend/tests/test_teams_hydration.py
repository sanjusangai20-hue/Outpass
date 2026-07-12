"""Regression tests for GET /api/teams and GET /api/teams/{id} hydration
after N+1 batching fix. Verifies heads[] and members[] are fully hydrated
with id/name/email/role/available fields.
"""
import os
import uuid
import pytest
import requests

BASE_URL = os.environ.get("EXPO_PUBLIC_BACKEND_URL", "https://ooo-approval-hub.preview.emergentagent.com").rstrip("/")
API = f"{BASE_URL}/api"
UID = uuid.uuid4().hex[:8]

REQUIRED_USER_FIELDS = {"id", "name", "email", "role", "available"}

STATE = {}


def _post(path, json=None, token=None):
    h = {"Content-Type": "application/json"}
    if token:
        h["Authorization"] = f"Bearer {token}"
    return requests.post(f"{API}{path}", json=json, headers=h, timeout=30)


def _get(path, token=None):
    h = {}
    if token:
        h["Authorization"] = f"Bearer {token}"
    return requests.get(f"{API}{path}", headers=h, timeout=30)


# ---- setup: HR login + create 2 heads + 2 members ----
def test_00_hr_login():
    r = _post("/auth/login", {"email": "hr@outpass.app", "password": "Admin@123"})
    assert r.status_code == 200, r.text
    STATE["hr_token"] = r.json()["token"]


@pytest.mark.parametrize(
    "role,key",
    [("TeamHead", "head1"), ("TeamHead", "head2"), ("Member", "mem1"), ("Member", "mem2")],
)
def test_01_register_users(role, key):
    email = f"{key}_{UID}@t.app"
    r = _post(
        "/auth/register",
        {"name": f"{key.title()}-{UID}", "email": email, "password": "Pass@123", "role": role},
    )
    assert r.status_code == 200, r.text
    STATE[key] = {"id": r.json()["user"]["id"], "email": email, "role": role, "name": f"{key.title()}-{UID}"}


def test_02_hr_create_team():
    r = _post("/teams", {"name": f"HydrateTeam-{UID}"}, token=STATE["hr_token"])
    assert r.status_code == 200, r.text
    body = r.json()
    STATE["team_id"] = body["id"]
    # newly created team must have empty hydration arrays
    assert body["heads"] == []
    assert body["members"] == []


def test_03_add_two_heads_by_email():
    for k in ("head1", "head2"):
        r = _post(f"/teams/{STATE['team_id']}/heads", {"email": STATE[k]["email"]}, token=STATE["hr_token"])
        assert r.status_code == 200, r.text
    body = r.json()
    assert STATE["head1"]["id"] in body["head_ids"]
    assert STATE["head2"]["id"] in body["head_ids"]


def test_04_add_two_members_by_email():
    for k in ("mem1", "mem2"):
        r = _post(f"/teams/{STATE['team_id']}/members", {"email": STATE[k]["email"]}, token=STATE["hr_token"])
        assert r.status_code == 200, r.text
    body = r.json()
    assert STATE["mem1"]["id"] in body["member_ids"]
    assert STATE["mem2"]["id"] in body["member_ids"]


# ---- CORE: GET /api/teams list hydration ----
def test_10_list_teams_hydrates_heads_and_members():
    r = _get("/teams", token=STATE["hr_token"])
    assert r.status_code == 200, r.text
    teams = r.json()
    assert isinstance(teams, list) and len(teams) >= 1

    target = next((t for t in teams if t["id"] == STATE["team_id"]), None)
    assert target is not None, "created team missing from list"

    # ids arrays
    assert set(target["head_ids"]) == {STATE["head1"]["id"], STATE["head2"]["id"]}
    assert set(target["member_ids"]) == {STATE["mem1"]["id"], STATE["mem2"]["id"]}

    # hydrated arrays: length matches ids
    assert len(target["heads"]) == 2, target["heads"]
    assert len(target["members"]) == 2, target["members"]

    # every hydrated user has all required fields
    for u in target["heads"] + target["members"]:
        assert REQUIRED_USER_FIELDS.issubset(u.keys()), f"missing fields: {u}"
        assert isinstance(u["available"], bool)
        assert u["role"] in ("HR", "TeamHead", "Member", "Security")

    # heads have correct role + emails match
    heads_by_id = {u["id"]: u for u in target["heads"]}
    assert heads_by_id[STATE["head1"]["id"]]["email"] == STATE["head1"]["email"]
    assert heads_by_id[STATE["head1"]["id"]]["role"] == "TeamHead"
    assert heads_by_id[STATE["head2"]["id"]]["email"] == STATE["head2"]["email"]

    members_by_id = {u["id"]: u for u in target["members"]}
    assert members_by_id[STATE["mem1"]["id"]]["email"] == STATE["mem1"]["email"]
    assert members_by_id[STATE["mem1"]["id"]]["role"] == "Member"
    assert members_by_id[STATE["mem2"]["id"]]["email"] == STATE["mem2"]["email"]


# ---- CORE: GET /api/teams/{id} single hydration ----
def test_11_get_team_by_id_hydrates_correctly():
    r = _get(f"/teams/{STATE['team_id']}", token=STATE["hr_token"])
    assert r.status_code == 200, r.text
    t = r.json()
    assert t["id"] == STATE["team_id"]
    assert len(t["heads"]) == 2
    assert len(t["members"]) == 2
    for u in t["heads"] + t["members"]:
        assert REQUIRED_USER_FIELDS.issubset(u.keys())
    # order preservation: hydrated array order should match ids order
    assert [h["id"] for h in t["heads"]] == t["head_ids"]
    assert [m["id"] for m in t["members"]] == t["member_ids"]


# ---- Edge: team with no heads/members still returns empty arrays ----
def test_12_empty_team_hydration():
    r = _post("/teams", {"name": f"EmptyTeam-{UID}"}, token=STATE["hr_token"])
    assert r.status_code == 200
    empty_id = r.json()["id"]

    r = _get("/teams", token=STATE["hr_token"])
    assert r.status_code == 200
    empty = next((t for t in r.json() if t["id"] == empty_id), None)
    assert empty is not None
    assert empty["heads"] == []
    assert empty["members"] == []
    assert empty["head_ids"] == []
    assert empty["member_ids"] == []


# ---- is_head / is_member flags still correct for the caller ----
def test_13_is_member_flag_for_member_caller():
    login = _post("/auth/login", {"email": STATE["mem1"]["email"], "password": "Pass@123"})
    assert login.status_code == 200
    tok = login.json()["token"]
    r = _get("/teams", token=tok)
    assert r.status_code == 200
    target = next(t for t in r.json() if t["id"] == STATE["team_id"])
    assert target["is_member"] is True
    assert target["is_head"] is False


def test_14_is_head_flag_for_head_caller():
    login = _post("/auth/login", {"email": STATE["head1"]["email"], "password": "Pass@123"})
    assert login.status_code == 200
    tok = login.json()["token"]
    r = _get("/teams", token=tok)
    assert r.status_code == 200
    target = next(t for t in r.json() if t["id"] == STATE["team_id"])
    assert target["is_head"] is True
    assert target["is_member"] is False

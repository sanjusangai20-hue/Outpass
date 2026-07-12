"""OutPass backend E2E API tests."""
import os
import uuid
import pytest
import requests

BASE_URL = os.environ.get("EXPO_PUBLIC_BACKEND_URL", "https://ooo-approval-hub.preview.emergentagent.com").rstrip("/")
API = f"{BASE_URL}/api"
UID = uuid.uuid4().hex[:6]

STATE = {}


def _post(path, json=None, token=None):
    h = {"Content-Type": "application/json"}
    if token:
        h["Authorization"] = f"Bearer {token}"
    return requests.post(f"{API}{path}", json=json, headers=h, timeout=30)


def _get(path, token=None, params=None):
    h = {}
    if token:
        h["Authorization"] = f"Bearer {token}"
    return requests.get(f"{API}{path}", headers=h, params=params, timeout=30)


# ---- health ----
def test_health():
    r = requests.get(f"{API}/health", timeout=10)
    assert r.status_code == 200 and r.json()["ok"] is True


# ---- auth: seeded HR login + duplicate HR register 403 ----
def test_hr_login_seeded():
    r = _post("/auth/login", {"email": "hr@outpass.app", "password": "Admin@123"})
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["user"]["role"] == "HR"
    STATE["hr_token"] = data["token"]
    STATE["hr_id"] = data["user"]["id"]


def test_hr_duplicate_register_403():
    r = _post("/auth/register", {"name": "HR2", "email": f"hr2_{UID}@outpass.app", "password": "Admin@123", "role": "HR"})
    assert r.status_code == 403, r.text


# ---- register 3 roles ----
def test_register_member():
    email = f"member_{UID}@t.app"
    r = _post("/auth/register", {"name": "Mem", "email": email, "password": "Pass@123", "role": "Member"})
    assert r.status_code == 200, r.text
    STATE["member_token"] = r.json()["token"]
    STATE["member_id"] = r.json()["user"]["id"]
    STATE["member_email"] = email


def test_register_teamhead():
    email = f"head_{UID}@t.app"
    r = _post("/auth/register", {"name": "Head", "email": email, "password": "Pass@123", "role": "TeamHead"})
    assert r.status_code == 200, r.text
    STATE["head_token"] = r.json()["token"]
    STATE["head_id"] = r.json()["user"]["id"]
    STATE["head_email"] = email


def test_register_security():
    email = f"sec_{UID}@t.app"
    r = _post("/auth/register", {"name": "Sec", "email": email, "password": "Pass@123", "role": "Security"})
    assert r.status_code == 200, r.text
    STATE["sec_token"] = r.json()["token"]
    STATE["sec_id"] = r.json()["user"]["id"]
    STATE["sec_email"] = email


# ---- HR creates team, adds head, adds member, blocks security ----
def test_hr_create_team():
    r = _post("/teams", {"name": f"Team-{UID}"}, token=STATE["hr_token"])
    assert r.status_code == 200, r.text
    STATE["team_id"] = r.json()["id"]


def test_add_head_by_email():
    r = _post(f"/teams/{STATE['team_id']}/heads", {"email": STATE["head_email"]}, token=STATE["hr_token"])
    assert r.status_code == 200, r.text
    assert STATE["head_id"] in r.json()["head_ids"]


def test_add_member_by_email():
    r = _post(f"/teams/{STATE['team_id']}/members", {"email": STATE["member_email"]}, token=STATE["hr_token"])
    assert r.status_code == 200, r.text
    assert STATE["member_id"] in r.json()["member_ids"]


def test_add_security_as_member_400():
    r = _post(f"/teams/{STATE['team_id']}/members", {"email": STATE["sec_email"]}, token=STATE["hr_token"])
    assert r.status_code == 400, r.text


# ---- self-join (create fresh member) ----
def test_member_self_join():
    email = f"mem2_{UID}@t.app"
    reg = _post("/auth/register", {"name": "Mem2", "email": email, "password": "Pass@123", "role": "Member"})
    assert reg.status_code == 200
    tok = reg.json()["token"]
    r = _post(f"/teams/{STATE['team_id']}/join", token=tok)
    assert r.status_code == 200, r.text
    assert reg.json()["user"]["id"] in r.json()["member_ids"]


# ---- availability toggle ----
def test_availability_toggle():
    r = _post("/auth/availability", {"available": False}, token=STATE["head_token"])
    assert r.status_code == 200 and r.json()["available"] is False
    r = _post("/auth/availability", {"available": True}, token=STATE["head_token"])
    assert r.status_code == 200 and r.json()["available"] is True


# ---- request lifecycle ----
def test_member_create_request():
    payload = {
        "team_id": STATE["team_id"],
        "approver_id": STATE["head_id"],
        "purpose": "Client meeting",
        "start_time": "2026-07-11T10:00:00Z",
        "end_time": "2026-07-11T12:00:00Z",
    }
    r = _post("/requests", payload, token=STATE["member_token"])
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "pending"
    STATE["req_id"] = body["id"]


def test_bad_approver_rejected():
    payload = {
        "team_id": STATE["team_id"],
        "approver_id": STATE["hr_id"],  # HR not head of team
        "purpose": "x", "start_time": "2026-07-11T10:00:00Z", "end_time": "2026-07-11T12:00:00Z",
    }
    r = _post("/requests", payload, token=STATE["member_token"])
    assert r.status_code == 400, r.text


def test_head_approves_returns_qr():
    r = _post(f"/requests/{STATE['req_id']}/decide", {"id": STATE["req_id"], "status": "approved"}, token=STATE["head_token"])
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "approved"
    assert body["qr_token"]
    STATE["qr_token"] = body["qr_token"]


def test_member_notified_of_decision():
    r = _get("/notifications", token=STATE["member_token"])
    assert r.status_code == 200
    titles = [n["title"] for n in r.json()]
    assert any("Approved" in t for t in titles), titles


# ---- security verify ----
def test_security_verify_success():
    r = _post("/verify", {"token": STATE["qr_token"]}, token=STATE["sec_token"])
    assert r.status_code == 200, r.text
    assert r.json()["id"] == STATE["req_id"]


def test_security_verify_bad_token():
    r = _post("/verify", {"token": "not-a-real-token"}, token=STATE["sec_token"])
    assert r.status_code == 404


def test_notifications_list():
    r = _get("/notifications", token=STATE["head_token"])
    assert r.status_code == 200
    assert any("New OOO Request" in n["title"] for n in r.json())

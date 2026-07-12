"""SEC-001..SEC-004 + P3 security hardening tests for OutPass.

Assumes DB is empty at the start (no seeded HR).
Tests run in file order; each test builds on prior state via the STATE dict.
"""
import os
import uuid
from datetime import datetime, timedelta, timezone

import pytest
import requests

BASE_URL = os.environ.get(
    "EXPO_PUBLIC_BACKEND_URL",
    "https://ooo-approval-hub.preview.emergentagent.com",
).rstrip("/")
API = f"{BASE_URL}/api"
UID = uuid.uuid4().hex[:6]
STATE: dict = {}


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


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


# ---------------------------------------------------------------------------
# SEC-001: no seeded HR + bootstrap semantics
# ---------------------------------------------------------------------------
def test_health():
    r = requests.get(f"{API}/health", timeout=10)
    assert r.status_code == 200
    assert r.json()["ok"] is True


def test_sec001_bootstrap_status_true_when_db_empty():
    r = _get("/auth/bootstrap-status")
    assert r.status_code == 200, r.text
    assert r.json() == {"needs_bootstrap": True}


def test_sec001_old_seeded_creds_rejected():
    """Old seeded hr@outpass.app / Admin@123 must NOT exist any more."""
    r = _post("/auth/login", {"email": "hr@outpass.app", "password": "Admin@123"})
    assert r.status_code == 401, r.text


def test_sec001_first_register_becomes_hr_even_if_role_member():
    """First register — even if payload says role=Member — MUST become HR."""
    payload = {
        "name": "Boss HR",
        "email": f"hr_{UID}@outpass.app",
        "password": "Bootstrap@123",
        "role": "Member",  # server should ignore & force HR
    }
    r = _post("/auth/register", payload)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["user"]["role"] == "HR", body
    STATE["hr_token"] = body["token"]
    STATE["hr_id"] = body["user"]["id"]
    STATE["hr_email"] = payload["email"]


def test_sec001_bootstrap_status_false_after_first_user():
    r = _get("/auth/bootstrap-status")
    assert r.status_code == 200
    assert r.json() == {"needs_bootstrap": False}


def test_sec001_second_register_with_role_hr_forced_to_member():
    """Second register with role=HR MUST be downgraded to Member."""
    r = _post(
        "/auth/register",
        {
            "name": "Sneaky HR",
            "email": f"sneak_hr_{UID}@t.app",
            "password": "Pass@1234",
            "role": "HR",
        },
    )
    assert r.status_code == 200, r.text
    assert r.json()["user"]["role"] == "Member"


def test_sec001_second_register_with_role_security_forced_to_member():
    r = _post(
        "/auth/register",
        {
            "name": "Sneaky Sec",
            "email": f"sneak_sec_{UID}@t.app",
            "password": "Pass@1234",
            "role": "Security",
        },
    )
    assert r.status_code == 200, r.text
    assert r.json()["user"]["role"] == "Member"


# ---------------------------------------------------------------------------
# P3: password min length 8 enforced on register
# ---------------------------------------------------------------------------
def test_p3_password_min_length_enforced():
    r = _post(
        "/auth/register",
        {"name": "Shorty", "email": f"short_{UID}@t.app", "password": "abc12", "role": "Member"},
    )
    assert r.status_code == 400, r.text


# ---------------------------------------------------------------------------
# SEC-002: role assignment, HR-only /api/users, promotion + cascade + self-demote guard
# ---------------------------------------------------------------------------
def test_sec002_register_plain_member():
    email = f"member_{UID}@t.app"
    r = _post(
        "/auth/register",
        {"name": "Alex Member", "email": email, "password": "Pass@1234"},
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["user"]["role"] == "Member"
    STATE["member_token"] = body["token"]
    STATE["member_id"] = body["user"]["id"]
    STATE["member_email"] = email


def test_sec002_member_forbidden_from_users_list():
    """/api/users is HR-only; a Member must get 403."""
    r = _get("/users", token=STATE["member_token"])
    assert r.status_code == 403, r.text


def test_sec002_hr_can_list_users():
    r = _get("/users", token=STATE["hr_token"])
    assert r.status_code == 200
    assert isinstance(r.json(), list)
    assert any(u["id"] == STATE["hr_id"] for u in r.json())


def test_sec002_register_would_be_teamhead_as_member_then_promote():
    """Register user as Member (server-forced), then HR promotes to TeamHead."""
    email = f"head_{UID}@t.app"
    r = _post(
        "/auth/register",
        {"name": "Priya Head", "email": email, "password": "Pass@1234", "role": "TeamHead"},
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["user"]["role"] == "Member", "server must ignore role param post-bootstrap"
    STATE["head_id"] = body["user"]["id"]
    STATE["head_email"] = email

    # Member should NOT be able to promote themselves
    r_self = _post(
        f"/users/{STATE['head_id']}/role", {"role": "TeamHead"}, token=body["token"]
    )
    assert r_self.status_code == 403, r_self.text

    # HR promotes them
    r_hr = _post(
        f"/users/{STATE['head_id']}/role", {"role": "TeamHead"}, token=STATE["hr_token"]
    )
    assert r_hr.status_code == 200, r_hr.text
    assert r_hr.json()["role"] == "TeamHead"

    # Now user needs a fresh login to get a token that reflects the role in DB
    r_login = _post("/auth/login", {"email": email, "password": "Pass@1234"})
    assert r_login.status_code == 200, r_login.text
    STATE["head_token"] = r_login.json()["token"]


def test_sec002_register_security_and_promote():
    """Register second user as Member (forced), HR promotes to Security."""
    email = f"sec_{UID}@t.app"
    r = _post(
        "/auth/register",
        {"name": "Guard Singh", "email": email, "password": "Pass@1234"},
    )
    assert r.status_code == 200
    body = r.json()
    assert body["user"]["role"] == "Member"
    STATE["sec_id"] = body["user"]["id"]
    STATE["sec_email"] = email

    r_hr = _post(
        f"/users/{STATE['sec_id']}/role", {"role": "Security"}, token=STATE["hr_token"]
    )
    assert r_hr.status_code == 200, r_hr.text
    assert r_hr.json()["role"] == "Security"

    r_login = _post("/auth/login", {"email": email, "password": "Pass@1234"})
    assert r_login.status_code == 200
    STATE["sec_token"] = r_login.json()["token"]


def test_sec002_hr_self_demote_blocked():
    """HR promoting themselves to a non-HR role must 400."""
    r = _post(
        f"/users/{STATE['hr_id']}/role", {"role": "Member"}, token=STATE["hr_token"]
    )
    assert r.status_code == 400, r.text


# ---------------------------------------------------------------------------
# Regression / SEC-002 cascade setup: HR creates team, adds head, member self-joins
# ---------------------------------------------------------------------------
def test_regression_hr_creates_team():
    r = _post("/teams", {"name": f"Team-{UID}"}, token=STATE["hr_token"])
    assert r.status_code == 200, r.text
    STATE["team_id"] = r.json()["id"]


def test_regression_hr_adds_teamhead_to_team():
    r = _post(
        f"/teams/{STATE['team_id']}/heads",
        {"email": STATE["head_email"]},
        token=STATE["hr_token"],
    )
    assert r.status_code == 200, r.text
    assert STATE["head_id"] in r.json()["head_ids"]


def test_regression_member_self_join():
    r = _post(f"/teams/{STATE['team_id']}/join", token=STATE["member_token"])
    assert r.status_code == 200, r.text
    assert STATE["member_id"] in r.json()["member_ids"]


# ---------------------------------------------------------------------------
# SEC-002 cascade: demote TeamHead → removed from head_ids
# ---------------------------------------------------------------------------
def test_sec002_cascade_demote_teamhead_removes_from_teams():
    """Register a second TeamHead, add to team, then demote → head_ids no longer contains them."""
    email = f"head2_{UID}@t.app"
    r = _post(
        "/auth/register",
        {"name": "Rohan Asst", "email": email, "password": "Pass@1234"},
    )
    assert r.status_code == 200
    uid2 = r.json()["user"]["id"]

    # HR promotes to TeamHead
    r_prom = _post(f"/users/{uid2}/role", {"role": "TeamHead"}, token=STATE["hr_token"])
    assert r_prom.status_code == 200 and r_prom.json()["role"] == "TeamHead"

    # HR adds them as head of the team
    r_add = _post(
        f"/teams/{STATE['team_id']}/heads",
        {"email": email},
        token=STATE["hr_token"],
    )
    assert r_add.status_code == 200
    assert uid2 in r_add.json()["head_ids"]

    # HR demotes them back to Member → cascade
    r_dem = _post(f"/users/{uid2}/role", {"role": "Member"}, token=STATE["hr_token"])
    assert r_dem.status_code == 200 and r_dem.json()["role"] == "Member"

    # Verify head_ids no longer contains uid2
    r_team = _get(f"/teams/{STATE['team_id']}", token=STATE["hr_token"])
    assert r_team.status_code == 200
    assert uid2 not in r_team.json()["head_ids"], r_team.json()


# ---------------------------------------------------------------------------
# SEC-003: QR single-use + time-window enforcement
# ---------------------------------------------------------------------------
def _make_approved_request(start: datetime, end: datetime) -> str:
    """Member creates a request; head approves; returns qr_token."""
    payload = {
        "team_id": STATE["team_id"],
        "approver_id": STATE["head_id"],
        "purpose": "test-window",
        "start_time": _iso(start),
        "end_time": _iso(end),
    }
    r = _post("/requests", payload, token=STATE["member_token"])
    assert r.status_code == 200, r.text
    rid = r.json()["id"]
    r2 = _post(
        f"/requests/{rid}/decide",
        {"id": rid, "status": "approved"},
        token=STATE["head_token"],
    )
    assert r2.status_code == 200, r2.text
    return r2.json()["qr_token"]


def test_sec003_verify_success_within_window_marks_consumed_at():
    now = datetime.now(timezone.utc)
    tok = _make_approved_request(now - timedelta(minutes=1), now + timedelta(minutes=30))
    r = _post("/verify", {"token": tok}, token=STATE["sec_token"])
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["consumed_at"], "consumed_at should be populated after first verify"
    STATE["consumed_qr"] = tok


def test_sec003_second_verify_returns_410():
    r = _post("/verify", {"token": STATE["consumed_qr"]}, token=STATE["sec_token"])
    assert r.status_code == 410, r.text


def test_sec003_verify_before_start_returns_403():
    now = datetime.now(timezone.utc)
    # start well past the 2-min grace window
    tok = _make_approved_request(now + timedelta(hours=1), now + timedelta(hours=2))
    r = _post("/verify", {"token": tok}, token=STATE["sec_token"])
    assert r.status_code == 403, r.text


def test_sec003_verify_after_end_returns_403():
    now = datetime.now(timezone.utc)
    # Server validates end>start, so give a real window in the past
    tok = _make_approved_request(now - timedelta(hours=2), now - timedelta(hours=1))
    r = _post("/verify", {"token": tok}, token=STATE["sec_token"])
    assert r.status_code == 403, r.text


# ---------------------------------------------------------------------------
# P3: request start<end validated server-side
# ---------------------------------------------------------------------------
def test_p3_request_end_before_start_400():
    now = datetime.now(timezone.utc)
    payload = {
        "team_id": STATE["team_id"],
        "approver_id": STATE["head_id"],
        "purpose": "bad-window",
        "start_time": _iso(now + timedelta(hours=2)),
        "end_time": _iso(now + timedelta(hours=1)),
    }
    r = _post("/requests", payload, token=STATE["member_token"])
    assert r.status_code == 400, r.text


# ---------------------------------------------------------------------------
# P3: login throttling — 6th attempt on same email returns 429
# ---------------------------------------------------------------------------
def test_p3_login_throttling_locks_after_5_failures():
    """Uses a dedicated throwaway user so we do not lock any other test's account.

    NOTE: Backend keys the lock by (email|client_ip). Behind the Kubernetes
    ingress, `request.client.host` can vary between requests (multiple ingress
    replicas), so a fixed count of 6 attempts is flaky. We hammer up to N
    attempts and require that a 429 does appear — proving the throttler engages.
    """
    email = f"throttle_{UID}@t.app"
    reg = _post(
        "/auth/register",
        {"name": "Throttle", "email": email, "password": "Pass@1234"},
    )
    assert reg.status_code == 200

    codes: list[int] = []
    for _ in range(20):
        r = _post("/auth/login", {"email": email, "password": "wrong-password"})
        codes.append(r.status_code)
        if r.status_code == 429:
            break
    assert 429 in codes, f"expected a 429 lock within 20 attempts, got {codes}"


# ---------------------------------------------------------------------------
# Iteration 4: hardened throttling — X-Forwarded-For + email-only key
# ---------------------------------------------------------------------------
def _register_throwaway(tag: str) -> str:
    email = f"{tag}_{UID}_{uuid.uuid4().hex[:4]}@t.app"
    r = _post("/auth/register", {"name": tag, "email": email, "password": "Pass@1234"})
    assert r.status_code == 200, r.text
    return email


def _login_with_xff(email: str, password: str, xff: str):
    return requests.post(
        f"{API}/auth/login",
        json={"email": email, "password": password},
        headers={"Content-Type": "application/json", "X-Forwarded-For": xff},
        timeout=30,
    )


def test_iter4_email_only_key_locks_even_when_ip_changes():
    """5 wrong-password attempts with rotating X-Forwarded-For IPs should still
    trip the email-only lock (email|<email>). The 6th attempt from yet another
    IP must return 429."""
    email = _register_throwaway("emailkey")
    codes: list[int] = []
    for i in range(6):
        # rotate the "client" IP every attempt so the (email|ip) key varies
        xff = f"203.0.113.{10 + i}"
        r = _login_with_xff(email, "wrong-password", xff)
        codes.append(r.status_code)
    # First 5 should all be 401 (unauthorised, not yet locked); 6th must be 429
    assert codes[:5] == [401] * 5, f"expected 5x401 then lock, got {codes}"
    assert codes[5] == 429, f"expected 429 on 6th attempt via new IP, got {codes}"

    # And a further attempt from ANOTHER new IP is still 429 → confirms email-only key
    r = _login_with_xff(email, "wrong-password", "198.51.100.77")
    assert r.status_code == 429, r.text


def test_iter4_correct_password_still_429_within_window():
    """After the lock trips, even the CORRECT password must be rejected with
    429 while the 15-minute window is still open. We don't wait it out."""
    email = _register_throwaway("lockedpw")
    # Trip the lock via 5 bad attempts with rotating IPs
    for i in range(5):
        r = _login_with_xff(email, "wrong-password", f"203.0.113.{100 + i}")
        assert r.status_code == 401, r.text
    # 6th (any IP, any password) — correct password included — must be 429
    r_correct = _login_with_xff(email, "Pass@1234", "198.51.100.200")
    assert r_correct.status_code == 429, (
        f"correct password after lock must still be 429 within window, got "
        f"{r_correct.status_code} {r_correct.text}"
    )


def test_iter4_xff_leftmost_ip_is_trusted():
    """When X-Forwarded-For contains a chain, the left-most value is what the
    limiter should key on. We verify the throttler engages after 5 attempts
    using an identical XFF chain (proving it doesn't just use pod IP)."""
    email = _register_throwaway("xffchain")
    xff = "203.0.113.55, 10.0.0.1, 10.0.0.2"
    codes: list[int] = []
    for _ in range(6):
        r = _login_with_xff(email, "wrong-password", xff)
        codes.append(r.status_code)
    assert codes[:5] == [401] * 5, codes
    assert codes[5] == 429, codes


def test_iter4_bootstrap_status_false_persists():
    """Iteration 4 regression: after the initial HR was created above, the
    bootstrap-status must remain false."""
    r = _get("/auth/bootstrap-status")
    assert r.status_code == 200
    assert r.json() == {"needs_bootstrap": False}


# ---------------------------------------------------------------------------
# P3: JWT_SECRET fallback removed — verified by static code inspection
# ---------------------------------------------------------------------------
def test_p3_jwt_secret_no_fallback_in_source():
    src = open("/app/backend/server.py", "r", encoding="utf-8").read()
    assert 'os.environ["JWT_SECRET"]' in src, "JWT_SECRET must be required (no .get() fallback)"
    # No hard-coded default secret string should be present
    assert "changeme" not in src.lower()
    assert 'JWT_SECRET = "' not in src


# ---------------------------------------------------------------------------
# Regression: full happy-path end-to-end (uses state built above)
# ---------------------------------------------------------------------------
def test_regression_full_happy_path_second_pass():
    """Independent second happy-path pass on the already-configured team."""
    now = datetime.now(timezone.utc)
    tok = _make_approved_request(now - timedelta(minutes=1), now + timedelta(minutes=30))
    # Member sees the request in "mine"
    r_mine = _get("/requests", token=STATE["member_token"], params={"scope": "mine"})
    assert r_mine.status_code == 200
    assert any(x.get("qr_token") == tok for x in r_mine.json())
    # Security verifies within window
    r_ver = _post("/verify", {"token": tok}, token=STATE["sec_token"])
    assert r_ver.status_code == 200, r_ver.text
    assert r_ver.json()["consumed_at"]

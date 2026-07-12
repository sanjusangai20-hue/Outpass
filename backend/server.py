"""OutPass backend — OOO Approval Workflow API."""
from __future__ import annotations

import logging
import os
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import List, Literal, Optional

import bcrypt
import jwt
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, APIRouter, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from motor.motor_asyncio import AsyncIOMotorClient
from pydantic import BaseModel, EmailStr, Field

ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / ".env")

MONGO_URL = os.environ["MONGO_URL"]
DB_NAME = os.environ["DB_NAME"]
try:
    JWT_SECRET = os.environ["JWT_SECRET"]
except KeyError as exc:  # fail fast — never fall back to a hard-coded secret
    raise RuntimeError("JWT_SECRET env var must be set") from exc

JWT_ALG = "HS256"
TOKEN_TTL_MIN = 60 * 24 * 7  # one week
LOGIN_LOCK_THRESHOLD = 5
LOGIN_LOCK_WINDOW_SEC = 15 * 60  # 15 min sliding window
LOGIN_LOCK_DURATION_SEC = 15 * 60

client = AsyncIOMotorClient(MONGO_URL)
db = client[DB_NAME]

app = FastAPI(title="OutPass API")
api = APIRouter(prefix="/api")

security = HTTPBearer(auto_error=True)

Role = Literal["HR", "TeamHead", "Member", "Security"]

# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------
class RegisterIn(BaseModel):
    name: str
    email: EmailStr
    password: str
    # Role is intentionally optional: it is honoured only during HR bootstrap
    # (when no users exist yet). Every other registration is forced to "Member".
    role: Optional[Role] = None


class LoginIn(BaseModel):
    email: EmailStr
    password: str


class UserOut(BaseModel):
    id: str
    name: str
    email: EmailStr
    role: Role
    available: bool = True


class AuthOut(BaseModel):
    token: str
    user: UserOut


class BootstrapStatus(BaseModel):
    needs_bootstrap: bool


class RoleChangeIn(BaseModel):
    role: Role


class TeamCreateIn(BaseModel):
    name: str


class TeamMemberIn(BaseModel):
    email: EmailStr


class TeamOut(BaseModel):
    id: str
    name: str
    head_ids: List[str]
    member_ids: List[str]
    heads: List[UserOut] = []
    members: List[UserOut] = []
    is_member: bool = False
    is_head: bool = False


class RequestCreateIn(BaseModel):
    team_id: str
    approver_id: str
    purpose: str
    start_time: str  # ISO
    end_time: str  # ISO


class RequestOut(BaseModel):
    id: str
    member_id: str
    member_name: str
    team_id: str
    team_name: str
    approver_id: str
    approver_name: str
    purpose: str
    start_time: str
    end_time: str
    status: Literal["pending", "approved", "rejected"]
    created_at: str
    decided_at: Optional[str] = None
    qr_token: Optional[str] = None
    consumed_at: Optional[str] = None


class DecisionIn(BaseModel):
    id: str
    status: Literal["approved", "rejected"]


class AvailabilityIn(BaseModel):
    available: bool


class VerifyIn(BaseModel):
    token: str


class NotificationOut(BaseModel):
    id: str
    user_id: str
    title: str
    body: str
    read: bool
    created_at: str


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def hash_pw(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_pw(password: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode("utf-8"), hashed.encode("utf-8"))
    except Exception:
        return False


def create_token(user_id: str) -> str:
    payload = {
        "sub": user_id,
        "exp": datetime.now(timezone.utc) + timedelta(minutes=TOKEN_TTL_MIN),
        "iat": datetime.now(timezone.utc),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALG)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def parse_iso(value: str) -> datetime:
    try:
        # Accept "Z" suffix by normalising to +00:00
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, TypeError):
        raise HTTPException(status_code=400, detail="Invalid ISO datetime")


def user_doc_to_out(doc: dict) -> UserOut:
    return UserOut(
        id=doc["id"],
        name=doc["name"],
        email=doc["email"],
        role=doc["role"],
        available=doc.get("available", True),
    )


# Login throttling — simple in-memory sliding window.
# Not distributed-safe, but fine for a single-process pod and drastically raises
# the cost of credential-stuffing.
_login_attempts: dict[str, list[float]] = {}
_login_locked_until: dict[str, float] = {}


def _now_ts() -> float:
    return datetime.now(timezone.utc).timestamp()


def _check_login_lock(key: str) -> None:
    ts = _now_ts()
    lock = _login_locked_until.get(key)
    if lock and lock > ts:
        wait = int(lock - ts)
        raise HTTPException(status_code=429, detail=f"Too many attempts. Try again in {wait}s.")
    # trim old attempts
    window_start = ts - LOGIN_LOCK_WINDOW_SEC
    _login_attempts[key] = [t for t in _login_attempts.get(key, []) if t >= window_start]


def _record_login_failure(key: str) -> None:
    ts = _now_ts()
    _login_attempts.setdefault(key, []).append(ts)
    if len(_login_attempts[key]) >= LOGIN_LOCK_THRESHOLD:
        _login_locked_until[key] = ts + LOGIN_LOCK_DURATION_SEC


def _reset_login_state(key: str) -> None:
    _login_attempts.pop(key, None)
    _login_locked_until.pop(key, None)


async def get_current_user(cred: HTTPAuthorizationCredentials = Depends(security)) -> dict:
    try:
        payload = jwt.decode(cred.credentials, JWT_SECRET, algorithms=[JWT_ALG])
        user_id = payload.get("sub")
        if not user_id:
            raise HTTPException(status_code=401, detail="Invalid token")
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Invalid token")

    user = await db.users.find_one({"id": user_id}, {"_id": 0})
    if not user:
        raise HTTPException(status_code=401, detail="User not found")
    return user


def require_role(*roles: Role):
    async def guard(user: dict = Depends(get_current_user)):
        if user["role"] not in roles:
            raise HTTPException(status_code=403, detail=f"Requires role: {roles}")
        return user
    return guard


async def add_notification(user_id: str, title: str, body: str) -> None:
    doc = {
        "id": str(uuid.uuid4()),
        "user_id": user_id,
        "title": title,
        "body": body,
        "read": False,
        "created_at": now_iso(),
    }
    await db.notifications.insert_one(doc)


async def _users_exist() -> bool:
    return (await db.users.count_documents({}, limit=1)) > 0


# ---------------------------------------------------------------------------
# Auth
# ---------------------------------------------------------------------------
@api.get("/auth/bootstrap-status", response_model=BootstrapStatus)
async def bootstrap_status():
    """Tells the client whether the very first HR admin still needs to be created."""
    return BootstrapStatus(needs_bootstrap=not await _users_exist())


@api.post("/auth/register", response_model=AuthOut)
async def register(payload: RegisterIn):
    email = payload.email.lower().strip()
    if len(payload.password) < 8:
        raise HTTPException(status_code=400, detail="Password must be at least 8 characters")
    if await db.users.find_one({"email": email}):
        raise HTTPException(status_code=409, detail="Email already registered")

    # Bootstrap semantics:
    #   * If NO users exist: the very first registrant becomes HR (whatever role
    #     they pass — force HR so a mis-typed body still yields an HR).
    #   * Otherwise: force role = Member. Elevated roles (TeamHead / Security /
    #     more HRs) are assigned server-side by an existing HR via
    #     POST /api/users/{id}/role.
    first_user = not await _users_exist()
    if first_user:
        role: Role = "HR"
    else:
        role = "Member"

    user = {
        "id": str(uuid.uuid4()),
        "name": payload.name.strip(),
        "email": email,
        "password_hash": hash_pw(payload.password),
        "role": role,
        "available": True,
        "created_at": now_iso(),
    }
    await db.users.insert_one(user)
    return AuthOut(token=create_token(user["id"]), user=user_doc_to_out(user))


@api.post("/auth/login", response_model=AuthOut)
async def login(payload: LoginIn, request: Request):
    email = payload.email.lower().strip()
    # Behind the K8s ingress `request.client.host` is the pod IP, not the real
    # user's IP — trust X-Forwarded-For's left-most value when present so the
    # rate limiter tracks the actual caller. Also key by email alone as a
    # backup so an attacker can't bypass simply by hopping IPs.
    xff = request.headers.get("x-forwarded-for")
    real_ip = xff.split(",")[0].strip() if xff else (request.client.host if request.client else "unknown")
    email_key = f"email|{email}"
    ip_key = f"ip|{email}|{real_ip}"
    _check_login_lock(email_key)
    _check_login_lock(ip_key)

    user = await db.users.find_one({"email": email})
    if not user or not verify_pw(payload.password, user["password_hash"]):
        _record_login_failure(email_key)
        _record_login_failure(ip_key)
        raise HTTPException(status_code=401, detail="Invalid email or password")

    _reset_login_state(email_key)
    _reset_login_state(ip_key)
    return AuthOut(token=create_token(user["id"]), user=user_doc_to_out(user))


@api.get("/auth/me", response_model=UserOut)
async def me(user: dict = Depends(get_current_user)):
    return user_doc_to_out(user)


@api.post("/auth/availability", response_model=UserOut)
async def set_availability(
    payload: AvailabilityIn,
    user: dict = Depends(require_role("TeamHead")),
):
    await db.users.update_one({"id": user["id"]}, {"$set": {"available": payload.available}})
    user["available"] = payload.available
    return user_doc_to_out(user)


# ---------------------------------------------------------------------------
# Users (HR-only management)
# ---------------------------------------------------------------------------
@api.get("/users", response_model=List[UserOut])
async def list_users(role: Optional[Role] = None, user: dict = Depends(require_role("HR"))):
    q: dict = {}
    if role:
        q["role"] = role
    docs = await db.users.find(q, {"_id": 0}).sort("name", 1).to_list(1000)
    return [user_doc_to_out(d) for d in docs]


@api.post("/users/{user_id}/role", response_model=UserOut)
async def change_user_role(
    user_id: str,
    payload: RoleChangeIn,
    actor: dict = Depends(require_role("HR")),
):
    target = await db.users.find_one({"id": user_id}, {"_id": 0})
    if not target:
        raise HTTPException(status_code=404, detail="User not found")

    if actor["id"] == user_id and payload.role != "HR":
        raise HTTPException(status_code=400, detail="You cannot demote yourself. Ask another HR.")

    old_role = target["role"]
    if old_role == payload.role:
        return user_doc_to_out(target)

    await db.users.update_one({"id": user_id}, {"$set": {"role": payload.role}})
    # If a TeamHead is being demoted, remove them from all team head lists so
    # they cannot receive new requests.
    if old_role == "TeamHead" and payload.role != "TeamHead":
        await db.teams.update_many({"head_ids": user_id}, {"$pull": {"head_ids": user_id}})
    # Security users must not be team members.
    if payload.role == "Security":
        await db.teams.update_many({"member_ids": user_id}, {"$pull": {"member_ids": user_id}})
        await db.teams.update_many({"head_ids": user_id}, {"$pull": {"head_ids": user_id}})

    target["role"] = payload.role
    return user_doc_to_out(target)


# ---------------------------------------------------------------------------
# Teams
# ---------------------------------------------------------------------------
async def _hydrate_team(team: dict, current_user_id: str, cache: Optional[dict] = None) -> TeamOut:
    ids = list(set(team.get("head_ids", []) + team.get("member_ids", [])))
    if cache is None:
        docs = await db.users.find({"id": {"$in": ids}}, {"_id": 0}).to_list(len(ids) or 1)
        cache = {d["id"]: d for d in docs}
    heads = [cache[i] for i in team.get("head_ids", []) if i in cache]
    members = [cache[i] for i in team.get("member_ids", []) if i in cache]
    return TeamOut(
        id=team["id"],
        name=team["name"],
        head_ids=team.get("head_ids", []),
        member_ids=team.get("member_ids", []),
        heads=[user_doc_to_out(h) for h in heads],
        members=[user_doc_to_out(m) for m in members],
        is_member=current_user_id in team.get("member_ids", []),
        is_head=current_user_id in team.get("head_ids", []),
    )


@api.get("/teams", response_model=List[TeamOut])
async def list_teams(user: dict = Depends(get_current_user)):
    teams = await db.teams.find({}, {"_id": 0}).sort("name", 1).to_list(1000)
    all_ids: set[str] = set()
    for t in teams:
        all_ids.update(t.get("head_ids", []))
        all_ids.update(t.get("member_ids", []))
    docs = (
        await db.users.find({"id": {"$in": list(all_ids)}}, {"_id": 0}).to_list(len(all_ids) or 1)
        if all_ids else []
    )
    cache = {d["id"]: d for d in docs}
    return [await _hydrate_team(t, user["id"], cache) for t in teams]


@api.post("/teams", response_model=TeamOut)
async def create_team(payload: TeamCreateIn, user: dict = Depends(require_role("HR"))):
    team = {
        "id": str(uuid.uuid4()),
        "name": payload.name.strip(),
        "head_ids": [],
        "member_ids": [],
        "created_at": now_iso(),
    }
    await db.teams.insert_one(team)
    return await _hydrate_team(team, user["id"])


@api.get("/teams/{team_id}", response_model=TeamOut)
async def get_team(team_id: str, user: dict = Depends(get_current_user)):
    team = await db.teams.find_one({"id": team_id}, {"_id": 0})
    if not team:
        raise HTTPException(status_code=404, detail="Team not found")
    return await _hydrate_team(team, user["id"])


@api.post("/teams/{team_id}/join", response_model=TeamOut)
async def join_team(team_id: str, user: dict = Depends(get_current_user)):
    if user["role"] not in ("Member", "TeamHead"):
        raise HTTPException(status_code=403, detail="Only Members can self-join")
    team = await db.teams.find_one({"id": team_id}, {"_id": 0})
    if not team:
        raise HTTPException(status_code=404, detail="Team not found")
    await db.teams.update_one({"id": team_id}, {"$addToSet": {"member_ids": user["id"]}})
    team = await db.teams.find_one({"id": team_id}, {"_id": 0})
    return await _hydrate_team(team, user["id"])


@api.post("/teams/{team_id}/leave", response_model=TeamOut)
async def leave_team(team_id: str, user: dict = Depends(get_current_user)):
    await db.teams.update_one({"id": team_id}, {"$pull": {"member_ids": user["id"]}})
    team = await db.teams.find_one({"id": team_id}, {"_id": 0})
    if not team:
        raise HTTPException(status_code=404, detail="Team not found")
    return await _hydrate_team(team, user["id"])


@api.post("/teams/{team_id}/members", response_model=TeamOut)
async def add_member(team_id: str, payload: TeamMemberIn, user: dict = Depends(get_current_user)):
    team = await db.teams.find_one({"id": team_id}, {"_id": 0})
    if not team:
        raise HTTPException(status_code=404, detail="Team not found")
    if user["role"] != "HR" and user["id"] not in team.get("head_ids", []):
        raise HTTPException(status_code=403, detail="Only HR or Team Heads can add members")
    target = await db.users.find_one({"email": payload.email.lower().strip()}, {"_id": 0})
    if not target:
        raise HTTPException(status_code=404, detail="User with that email not found. Ask them to register first.")
    if target["role"] == "Security":
        raise HTTPException(status_code=400, detail="Security users cannot be team members")
    await db.teams.update_one({"id": team_id}, {"$addToSet": {"member_ids": target["id"]}})
    team = await db.teams.find_one({"id": team_id}, {"_id": 0})
    return await _hydrate_team(team, user["id"])


@api.delete("/teams/{team_id}/members/{user_id}", response_model=TeamOut)
async def remove_member(team_id: str, user_id: str, user: dict = Depends(get_current_user)):
    team = await db.teams.find_one({"id": team_id}, {"_id": 0})
    if not team:
        raise HTTPException(status_code=404, detail="Team not found")
    if user["role"] != "HR" and user["id"] not in team.get("head_ids", []):
        raise HTTPException(status_code=403, detail="Only HR or Team Heads can remove members")
    await db.teams.update_one({"id": team_id}, {"$pull": {"member_ids": user_id}})
    team = await db.teams.find_one({"id": team_id}, {"_id": 0})
    return await _hydrate_team(team, user["id"])


@api.post("/teams/{team_id}/heads", response_model=TeamOut)
async def add_head(team_id: str, payload: TeamMemberIn, user: dict = Depends(require_role("HR"))):
    team = await db.teams.find_one({"id": team_id}, {"_id": 0})
    if not team:
        raise HTTPException(status_code=404, detail="Team not found")
    target = await db.users.find_one({"email": payload.email.lower().strip()}, {"_id": 0})
    if not target:
        raise HTTPException(status_code=404, detail="User with that email not found. Ask them to register first.")
    if target["role"] != "TeamHead":
        raise HTTPException(status_code=400, detail="User is not registered as a TeamHead")
    await db.teams.update_one({"id": team_id}, {"$addToSet": {"head_ids": target["id"]}})
    team = await db.teams.find_one({"id": team_id}, {"_id": 0})
    return await _hydrate_team(team, user["id"])


@api.delete("/teams/{team_id}/heads/{user_id}", response_model=TeamOut)
async def remove_head(team_id: str, user_id: str, user: dict = Depends(require_role("HR"))):
    team = await db.teams.find_one({"id": team_id}, {"_id": 0})
    if not team:
        raise HTTPException(status_code=404, detail="Team not found")
    await db.teams.update_one({"id": team_id}, {"$pull": {"head_ids": user_id}})
    team = await db.teams.find_one({"id": team_id}, {"_id": 0})
    return await _hydrate_team(team, user["id"])


@api.delete("/teams/{team_id}")
async def delete_team(team_id: str, user: dict = Depends(require_role("HR"))):
    await db.teams.delete_one({"id": team_id})
    return {"ok": True}


# ---------------------------------------------------------------------------
# Requests
# ---------------------------------------------------------------------------
def _req_doc_to_out(doc: dict) -> RequestOut:
    return RequestOut(
        id=doc["id"],
        member_id=doc["member_id"],
        member_name=doc["member_name"],
        team_id=doc["team_id"],
        team_name=doc["team_name"],
        approver_id=doc["approver_id"],
        approver_name=doc["approver_name"],
        purpose=doc["purpose"],
        start_time=doc["start_time"],
        end_time=doc["end_time"],
        status=doc["status"],
        created_at=doc["created_at"],
        decided_at=doc.get("decided_at"),
        qr_token=doc.get("qr_token") if doc["status"] == "approved" else None,
        consumed_at=doc.get("consumed_at"),
    )


@api.post("/requests", response_model=RequestOut)
async def create_request(payload: RequestCreateIn, user: dict = Depends(get_current_user)):
    team = await db.teams.find_one({"id": payload.team_id}, {"_id": 0})
    if not team:
        raise HTTPException(status_code=404, detail="Team not found")
    if user["id"] not in team.get("member_ids", []) and user["id"] not in team.get("head_ids", []):
        raise HTTPException(status_code=403, detail="You are not part of this team")
    if payload.approver_id not in team.get("head_ids", []):
        raise HTTPException(status_code=400, detail="Selected approver is not a head of this team")
    approver = await db.users.find_one({"id": payload.approver_id}, {"_id": 0})
    if not approver:
        raise HTTPException(status_code=404, detail="Approver not found")

    start_dt = parse_iso(payload.start_time)
    end_dt = parse_iso(payload.end_time)
    if end_dt <= start_dt:
        raise HTTPException(status_code=400, detail="End time must be after start time")

    doc = {
        "id": str(uuid.uuid4()),
        "member_id": user["id"],
        "member_name": user["name"],
        "team_id": team["id"],
        "team_name": team["name"],
        "approver_id": approver["id"],
        "approver_name": approver["name"],
        "purpose": payload.purpose.strip()[:500],
        "start_time": start_dt.isoformat(),
        "end_time": end_dt.isoformat(),
        "status": "pending",
        "created_at": now_iso(),
    }
    await db.requests.insert_one(doc)
    await add_notification(
        approver["id"],
        "New OOO Request",
        f"{user['name']} requested an outpass for {team['name']}.",
    )
    return _req_doc_to_out(doc)


@api.get("/requests", response_model=List[RequestOut])
async def list_requests(
    scope: Literal["mine", "pending", "assigned"] = "mine",
    user: dict = Depends(get_current_user),
):
    if scope == "mine":
        q = {"member_id": user["id"]}
    elif scope == "pending":
        if user["role"] != "TeamHead":
            raise HTTPException(status_code=403, detail="Only Team Heads")
        q = {"approver_id": user["id"], "status": "pending"}
    else:  # assigned
        if user["role"] != "TeamHead":
            raise HTTPException(status_code=403, detail="Only Team Heads")
        q = {"approver_id": user["id"]}
    docs = await db.requests.find(q, {"_id": 0}).sort("created_at", -1).to_list(1000)
    return [_req_doc_to_out(d) for d in docs]


@api.get("/requests/{req_id}", response_model=RequestOut)
async def get_request(req_id: str, user: dict = Depends(get_current_user)):
    doc = await db.requests.find_one({"id": req_id}, {"_id": 0})
    if not doc:
        raise HTTPException(status_code=404, detail="Request not found")
    if user["role"] not in ("HR", "Security") and user["id"] not in (doc["member_id"], doc["approver_id"]):
        raise HTTPException(status_code=403, detail="Not allowed")
    return _req_doc_to_out(doc)


@api.post("/requests/{req_id}/decide", response_model=RequestOut)
async def decide_request(
    req_id: str,
    payload: DecisionIn,
    user: dict = Depends(require_role("TeamHead")),
):
    doc = await db.requests.find_one({"id": req_id}, {"_id": 0})
    if not doc:
        raise HTTPException(status_code=404, detail="Request not found")
    if doc["approver_id"] != user["id"]:
        raise HTTPException(status_code=403, detail="You are not the assigned approver")
    if doc["status"] != "pending":
        raise HTTPException(status_code=400, detail=f"Already {doc['status']}")

    update = {
        "status": payload.status,
        "decided_at": now_iso(),
    }
    if payload.status == "approved":
        update["qr_token"] = secrets.token_urlsafe(24)
    await db.requests.update_one({"id": req_id}, {"$set": update})
    doc.update(update)
    await add_notification(
        doc["member_id"],
        f"Outpass {payload.status.title()}",
        f"{user['name']} {payload.status} your OOO request for {doc['team_name']}.",
    )
    return _req_doc_to_out(doc)


# ---------------------------------------------------------------------------
# Security: verify QR (time-window enforced + single-use)
# ---------------------------------------------------------------------------
@api.post("/verify", response_model=RequestOut)
async def verify_pass(payload: VerifyIn, user: dict = Depends(require_role("Security"))):
    doc = await db.requests.find_one({"qr_token": payload.token, "status": "approved"}, {"_id": 0})
    if not doc:
        raise HTTPException(status_code=404, detail="Invalid or unapproved pass")

    if doc.get("consumed_at"):
        raise HTTPException(status_code=410, detail=f"Pass already used at {doc['consumed_at']}")

    now = datetime.now(timezone.utc)
    start = parse_iso(doc["start_time"])
    end = parse_iso(doc["end_time"])
    # allow a small grace window before start_time (2 min) for clock skew
    grace = timedelta(minutes=2)
    if now < start - grace:
        raise HTTPException(status_code=403, detail=f"Pass is not yet valid (starts {doc['start_time']})")
    if now > end:
        raise HTTPException(status_code=403, detail=f"Pass expired at {doc['end_time']}")

    ts = now_iso()
    await db.requests.update_one({"id": doc["id"]}, {"$set": {"consumed_at": ts}})
    doc["consumed_at"] = ts
    await add_notification(
        doc["member_id"],
        "Outpass Verified",
        f"Your outpass was scanned by security at {ts}.",
    )
    return _req_doc_to_out(doc)


# ---------------------------------------------------------------------------
# Notifications
# ---------------------------------------------------------------------------
@api.get("/notifications", response_model=List[NotificationOut])
async def list_notifications(user: dict = Depends(get_current_user)):
    docs = await db.notifications.find({"user_id": user["id"]}, {"_id": 0}).sort("created_at", -1).to_list(200)
    return [NotificationOut(**d) for d in docs]


@api.post("/notifications/read-all")
async def mark_all_read(user: dict = Depends(get_current_user)):
    await db.notifications.update_many({"user_id": user["id"], "read": False}, {"$set": {"read": True}})
    return {"ok": True}


@api.get("/health")
async def health():
    return {"ok": True, "time": now_iso()}


# ---------------------------------------------------------------------------
# App wiring
# ---------------------------------------------------------------------------
app.include_router(api)

# CORS: we use bearer tokens (no cookies), so `allow_credentials=False` keeps
# the wildcard origin allowed by browsers without exposing an auth-cookie risk.
app.add_middleware(
    CORSMiddleware,
    allow_credentials=False,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
logger = logging.getLogger("outpass")


@app.on_event("startup")
async def startup() -> None:
    await db.users.create_index("email", unique=True)
    await db.teams.create_index("name")
    await db.requests.create_index("qr_token")
    logger.info("OutPass API ready.")


@app.on_event("shutdown")
async def shutdown() -> None:
    client.close()

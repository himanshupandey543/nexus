from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
import os
import secrets
import smtplib
import threading
import time
import urllib.error
import urllib.request
import uuid
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from email.message import EmailMessage
from hmac import compare_digest
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from fastapi import (
    Depends,
    FastAPI,
    HTTPException,
    Request,
    Response,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pwdlib import PasswordHash
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import (
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    create_engine,
    delete,
    event,
    func,
    select,
    text,
)
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker

from app.mcp_gateway import server as mcp_server
from app.mcp_gateway import transport_security as mcp_transport_security

logger = logging.getLogger("nexus.api")

try:
    from redis import Redis
except (
    ImportError
):  # SQLite-only tests and quick local development do not require Redis.
    Redis = None

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./nexus.db")
REDIS_URL = os.getenv("REDIS_URL", "")
OPA_URL = os.getenv("OPA_URL", "")
OPA_BEARER_TOKEN = os.getenv("OPA_BEARER_TOKEN", "")
SMTP_HOST = os.getenv("SMTP_HOST", "")
SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
SMTP_USERNAME = os.getenv("SMTP_USERNAME", "")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")
SMTP_FROM = os.getenv("SMTP_FROM", "noreply@nexus.local")
if (
    os.getenv("NEXUS_ENVIRONMENT", "development").lower() == "production"
    and not REDIS_URL
):
    raise RuntimeError(
        "REDIS_URL is required in production for replay protection and rate limits"
    )
if (
    os.getenv("NEXUS_ENVIRONMENT", "development").lower() == "production"
    and not SMTP_HOST
):
    raise RuntimeError(
        "SMTP_HOST is required in production to deliver account recovery email"
    )
if (
    os.getenv("NEXUS_ENVIRONMENT", "development").lower() == "production"
    and not OPA_URL
):
    raise RuntimeError("OPA_URL is required in production for policy decisions")
if REDIS_URL and Redis is None:
    raise RuntimeError("Install the redis package when REDIS_URL is configured")
redis_client = (
    Redis.from_url(
        REDIS_URL, decode_responses=True, socket_connect_timeout=2, socket_timeout=2
    )
    if REDIS_URL and Redis
    else None
)
connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, connect_args=connect_args, pool_pre_ping=True)
SessionLocal = sessionmaker(engine, expire_on_commit=False)
password_hash = PasswordHash.recommended()
SESSION_TTL = timedelta(hours=8)
COOKIE_SECURE = os.getenv("NEXUS_COOKIE_SECURE", "false").lower() == "true"
_frontend_origin_override = os.getenv("NEXUS_FRONTEND_ORIGIN", "")


def _https_origin_from_domain(domain: str) -> str:
    host = domain.strip().removeprefix("https://").removesuffix("/")
    return f"https://{host}" if host else ""


_vercel_frontend_origins = [
    origin
    for name in (
        "VERCEL_PROJECT_PRODUCTION_URL",
        "VERCEL_BRANCH_URL",
        "VERCEL_URL",
    )
    if (origin := _https_origin_from_domain(os.getenv(name, "")))
]
FRONTEND_ORIGINS = (
    [
        origin.strip().rstrip("/")
        for origin in _frontend_origin_override.split(",")
        if origin.strip()
    ]
    if _frontend_origin_override
    else list(dict.fromkeys(_vercel_frontend_origins or ["http://localhost:3000"]))
)
FRONTEND_ORIGIN = FRONTEND_ORIGINS[0]
if (
    os.getenv("NEXUS_ENVIRONMENT", "development").lower() == "production"
    and not COOKIE_SECURE
):
    raise RuntimeError("NEXUS_COOKIE_SECURE=true is required in production")
CAPABILITY_SECRET = os.getenv("NEXUS_CAPABILITY_SIGNING_SECRET", "")
if len(CAPABILITY_SECRET) < 32 or CAPABILITY_SECRET.startswith("REPLACE_"):
    raise RuntimeError(
        "Set NEXUS_CAPABILITY_SIGNING_SECRET to a random value with at least 32 characters; the example placeholder is not accepted"
    )
CAPABILITY_SIGNER = Ed25519PrivateKey.from_private_bytes(
    hashlib.sha256(CAPABILITY_SECRET.encode()).digest()
)
CAPABILITY_ROOT_PUBLIC_KEY = CAPABILITY_SIGNER.public_key()
AGENT_SIGNATURE_WINDOW_SECONDS = 300
AUTH_LOGIN_LIMIT = 10
AUTH_LOGIN_WINDOW_SECONDS = 900
_auth_limit_lock = threading.Lock()
_auth_login_attempts: dict[str, tuple[int, float]] = {}


class Base(DeclarativeBase):
    pass


class Organization(Base):
    __tablename__ = "organizations"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    name: Mapped[str] = mapped_column(String(120))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )


class User(Base):
    __tablename__ = "users"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    email: Mapped[str] = mapped_column(String(254), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(Text)
    active: Mapped[bool] = mapped_column(default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )


class Membership(Base):
    __tablename__ = "memberships"
    __table_args__ = (
        UniqueConstraint("user_id", "organization_id", name="uq_membership_user_org"),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    organization_id: Mapped[str] = mapped_column(
        ForeignKey("organizations.id"), index=True
    )
    role: Mapped[str] = mapped_column(String(30), default="Viewer")


class AuthSession(Base):
    __tablename__ = "auth_sessions"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    organization_id: Mapped[str] = mapped_column(
        ForeignKey("organizations.id"), index=True
    )
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    csrf_hash: Mapped[str] = mapped_column(String(64))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    revoked: Mapped[bool] = mapped_column(default=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )


class PasswordResetToken(Base):
    __tablename__ = "password_reset_tokens"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    used_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )


class Agent(Base):
    __tablename__ = "agents"
    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    organization_id: Mapped[str] = mapped_column(String(100), index=True)
    name: Mapped[str] = mapped_column(String(120))
    description: Mapped[str] = mapped_column(Text, default="")
    public_key: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(20), default="active")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )


class AgentNonce(Base):
    __tablename__ = "agent_nonces"
    __table_args__ = (
        UniqueConstraint("organization_id", "agent_id", "nonce", name="uq_agent_nonce"),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    organization_id: Mapped[str] = mapped_column(String(36), index=True)
    agent_id: Mapped[str] = mapped_column(ForeignKey("agents.id"), index=True)
    nonce: Mapped[str] = mapped_column(String(128))
    request_id: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )


class Capability(Base):
    __tablename__ = "capabilities"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    organization_id: Mapped[str] = mapped_column(String(36), index=True)
    subject_agent_id: Mapped[str] = mapped_column(ForeignKey("agents.id"), index=True)
    issuer_agent_id: Mapped[str | None] = mapped_column(
        ForeignKey("agents.id"), nullable=True
    )
    parent_id: Mapped[str | None] = mapped_column(
        ForeignKey("capabilities.id"), nullable=True, index=True
    )
    actions_json: Mapped[str] = mapped_column(Text)
    resources_json: Mapped[str] = mapped_column(Text)
    amount_limit_minor: Mapped[int | None] = mapped_column(Integer, nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    audience: Mapped[str] = mapped_column(String(120), default="nexus-gateway")
    signature: Mapped[str] = mapped_column(Text)
    signed_nonce: Mapped[str | None] = mapped_column(String(128), nullable=True)
    signed_timestamp: Mapped[int | None] = mapped_column(Integer, nullable=True)
    revoked: Mapped[bool] = mapped_column(default=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )


class Approval(Base):
    __tablename__ = "approvals"
    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    organization_id: Mapped[str] = mapped_column(String(100), index=True)
    agent_id: Mapped[str] = mapped_column(String(36), index=True)
    requested_by_user_id: Mapped[str] = mapped_column(
        ForeignKey("users.id"), index=True
    )
    action: Mapped[str] = mapped_column(String(100))
    resource: Mapped[str] = mapped_column(String(240))
    amount_minor: Mapped[int | None] = mapped_column(Integer, nullable=True)
    reason: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(20), default="pending")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )
    expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )


class Wallet(Base):
    __tablename__ = "wallets"
    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    organization_id: Mapped[str] = mapped_column(String(100), index=True)
    name: Mapped[str] = mapped_column(String(120))
    balance_minor: Mapped[int] = mapped_column(Integer, default=0)


class LedgerEntry(Base):
    __tablename__ = "ledger_entries"
    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    organization_id: Mapped[str] = mapped_column(String(100), index=True)
    wallet_id: Mapped[str] = mapped_column(ForeignKey("wallets.id"), index=True)
    agent_id: Mapped[str] = mapped_column(ForeignKey("agents.id"), index=True)
    amount_minor: Mapped[int] = mapped_column(Integer)
    idempotency_key: Mapped[str] = mapped_column(String(120), unique=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )


class Memory(Base):
    __tablename__ = "memories"
    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    organization_id: Mapped[str] = mapped_column(String(100), index=True)
    owner_agent_id: Mapped[str] = mapped_column(String(36), index=True)
    content: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )


class AuditEvent(Base):
    __tablename__ = "audit_events"
    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    organization_id: Mapped[str] = mapped_column(String(100), index=True)
    event_type: Mapped[str] = mapped_column(String(100))
    payload: Mapped[str] = mapped_column(Text)
    previous_hash: Mapped[str] = mapped_column(String(64))
    event_hash: Mapped[str] = mapped_column(String(64), index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )


class Policy(Base):
    __tablename__ = "policies"
    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    organization_id: Mapped[str] = mapped_column(String(100), index=True)
    created_by_user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    name: Mapped[str] = mapped_column(String(120))
    description: Mapped[str] = mapped_column(Text, default="")
    action: Mapped[str] = mapped_column(String(100))
    resource_prefix: Mapped[str] = mapped_column(String(240))
    max_amount_minor: Mapped[int | None] = mapped_column(Integer, nullable=True)
    enabled: Mapped[bool] = mapped_column(default=False, index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), index=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )


class Notification(Base):
    __tablename__ = "notifications"
    __table_args__ = (
        UniqueConstraint("user_id", "event_id", name="uq_notification_user_event"),
    )
    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    organization_id: Mapped[str] = mapped_column(String(100), index=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    event_id: Mapped[str] = mapped_column(
        ForeignKey("audit_events.id", ondelete="CASCADE"), index=True
    )
    event_type: Mapped[str] = mapped_column(String(100))
    title: Mapped[str] = mapped_column(String(160))
    summary: Mapped[str] = mapped_column(String(500))
    severity: Mapped[str] = mapped_column(String(20))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), index=True
    )
    read_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )


class Task(Base):
    __tablename__ = "tasks"
    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    organization_id: Mapped[str] = mapped_column(String(100), index=True)
    created_by_user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    assigned_agent_id: Mapped[str | None] = mapped_column(
        ForeignKey("agents.id"), nullable=True, index=True
    )
    title: Mapped[str] = mapped_column(String(160))
    instructions: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(24), default="queued", index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), index=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )


class Execution(Base):
    __tablename__ = "executions"
    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    organization_id: Mapped[str] = mapped_column(String(100), index=True)
    task_id: Mapped[str] = mapped_column(ForeignKey("tasks.id"), index=True)
    status: Mapped[str] = mapped_column(String(24), index=True)
    started_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    finished_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    exit_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    stdout: Mapped[str] = mapped_column(Text, default="")
    stderr: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), index=True
    )


if (
    DATABASE_URL.startswith("sqlite")
    and os.getenv("NEXUS_AUTO_CREATE_SCHEMA", "true").lower() == "true"
):
    Base.metadata.create_all(engine)


@event.listens_for(Session, "after_begin")
def set_postgres_tenant_context(session: Session, transaction, connection):
    organization_id = session.info.get("organization_id")
    if organization_id and connection.dialect.name == "postgresql":
        connection.execute(
            text("SELECT set_config('nexus.organization_id', :organization_id, true)"),
            {"organization_id": organization_id},
        )


def set_organization_context(db: Session, organization_id: str) -> None:
    db.info["organization_id"] = organization_id
    if db.get_bind().dialect.name == "postgresql":
        db.execute(
            text("SELECT set_config('nexus.organization_id', :organization_id, true)"),
            {"organization_id": organization_id},
        )


@asynccontextmanager
async def lifespan(_: FastAPI):
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
    except Exception as error:
        raise RuntimeError("Database is unavailable; refusing to start") from error
    if redis_client is not None:
        try:
            redis_client.ping()
        except Exception as error:
            raise RuntimeError(
                "Redis is configured but unavailable; refusing to start without replay and rate-limit storage"
            ) from error
    if OPA_URL:
        try:
            await asyncio.to_thread(check_opa_health)
        except Exception as error:
            raise RuntimeError(
                "OPA is configured but unavailable; refusing to start without policy enforcement"
            ) from error
    expiry_worker = asyncio.create_task(approval_expiry_loop())
    try:
        async with mcp_server.session_manager.run():
            yield
    finally:
        expiry_worker.cancel()
        try:
            await expiry_worker
        except asyncio.CancelledError:
            pass


def expire_pending_approvals() -> int:
    expired_count = 0
    with SessionLocal() as db:
        organizations = db.scalars(select(Membership.organization_id).distinct()).all()
        for organization_id in organizations:
            set_organization_context(db, organization_id)
            expired = db.scalars(
                select(Approval)
                .where(
                    Approval.organization_id == organization_id,
                    Approval.status == "pending",
                    Approval.expires_at <= datetime.now(UTC),
                )
                .order_by(Approval.expires_at)
                .limit(500)
                .with_for_update(skip_locked=True)
            ).all()
            for approval in expired:
                approval.status = "expired"
                audit(
                    db,
                    organization_id,
                    "approval.expired",
                    {"approval_id": approval.id, "agent_id": approval.agent_id},
                )
            if expired:
                db.commit()
                expired_count += len(expired)
    return expired_count


async def approval_expiry_loop() -> None:
    while True:
        try:
            await asyncio.to_thread(expire_pending_approvals)
        except Exception:
            logger.exception("Approval expiry sweep failed")
        await asyncio.sleep(30)


def check_opa_health() -> None:
    with urllib.request.urlopen(f"{OPA_URL.rstrip('/')}/health", timeout=3) as response:
        if response.status != 200:
            raise RuntimeError("OPA health check failed")


app = FastAPI(title="NEXUS API", version="0.1.0", docs_url="/docs", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=FRONTEND_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=[
        "content-type",
        "x-csrf-token",
        "mcp-protocol-version",
        "mcp-session-id",
        "last-event-id",
    ],
    expose_headers=["mcp-session-id", "mcp-protocol-version"],
)
app.mount(
    "/mcp",
    mcp_server.streamable_http_app(
        streamable_http_path="/", transport_security=mcp_transport_security
    ),
    name="mcp",
)


def db_session():
    with SessionLocal() as session:
        yield session


@dataclass(frozen=True)
class Principal:
    user_id: str
    organization_id: str
    email: str
    role: str
    session_id: str


def _hash_secret(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def record_login_attempt(email: str) -> int:
    key = f"nexus:login:{_hash_secret(email)}"
    if redis_client is not None:
        try:
            count = redis_client.incr(key)
            if count == 1:
                redis_client.expire(key, AUTH_LOGIN_WINDOW_SECONDS)
            return int(count)
        except Exception as error:
            raise HTTPException(
                503, "Login protection storage is unavailable"
            ) from error
    now = time.monotonic()
    with _auth_limit_lock:
        if len(_auth_login_attempts) >= 10_000:
            for expired_key, (_, expires) in list(_auth_login_attempts.items()):
                if expires <= now:
                    _auth_login_attempts.pop(expired_key, None)
            if len(_auth_login_attempts) >= 10_000 and key not in _auth_login_attempts:
                raise HTTPException(503, "Login protection is at capacity")
        count, expires = _auth_login_attempts.get(key, (0, 0))
        if expires <= now:
            count, expires = 0, now + AUTH_LOGIN_WINDOW_SECONDS
        count += 1
        _auth_login_attempts[key] = (count, expires)
        return count


def clear_login_attempts(email: str) -> None:
    key = f"nexus:login:{_hash_secret(email)}"
    if redis_client is not None:
        try:
            redis_client.delete(key)
        except Exception as error:
            raise HTTPException(
                503, "Login protection storage is unavailable"
            ) from error
        return
    with _auth_limit_lock:
        _auth_login_attempts.pop(key, None)


def current_principal(request: Request, db: Session = Depends(db_session)) -> Principal:
    raw = request.cookies.get("nexus_session")
    if not raw:
        raise HTTPException(401, "Authentication required")
    session = db.scalar(
        select(AuthSession).where(
            AuthSession.token_hash == _hash_secret(raw), AuthSession.revoked.is_(False)
        )
    )
    now = datetime.now(UTC)
    if not session:
        raise HTTPException(401, "Session expired")
    expiry = (
        session.expires_at.replace(tzinfo=UTC)
        if session.expires_at.tzinfo is None
        else session.expires_at
    )
    if expiry <= now:
        session.revoked = True
        db.commit()
        raise HTTPException(401, "Session expired")
    set_organization_context(db, session.organization_id)
    membership = db.scalar(
        select(Membership).where(
            Membership.user_id == session.user_id,
            Membership.organization_id == session.organization_id,
        )
    )
    user = db.get(User, session.user_id)
    if not user or not user.active or not membership:
        raise HTTPException(401, "Session expired")
    if request.method not in {"GET", "HEAD", "OPTIONS"}:
        csrf = request.cookies.get("nexus_csrf")
        supplied = request.headers.get("x-csrf-token", "")
        if (
            not csrf
            or not compare_digest(csrf, supplied)
            or not compare_digest(_hash_secret(csrf), session.csrf_hash)
        ):
            raise HTTPException(403, "CSRF verification failed")
    return Principal(
        user.id, session.organization_id, user.email, membership.role, session.id
    )


def tenant(principal: Principal = Depends(current_principal)) -> str:
    return principal.organization_id


def require_roles(*roles: str):
    def check(principal: Principal = Depends(current_principal)) -> Principal:
        if principal.role not in roles:
            raise HTTPException(403, "This role cannot perform the requested operation")
        return principal

    return check


def _issue_session(
    user: User, organization_id: str, db: Session, response: Response
) -> str:
    raw_session = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(32)
    record = AuthSession(
        id=str(uuid.uuid4()),
        user_id=user.id,
        organization_id=organization_id,
        token_hash=_hash_secret(raw_session),
        csrf_hash=_hash_secret(csrf),
        expires_at=datetime.now(UTC) + SESSION_TTL,
    )
    db.add(record)
    db.commit()
    response.set_cookie(
        "nexus_session",
        raw_session,
        httponly=True,
        secure=COOKIE_SECURE,
        samesite="strict",
        max_age=int(SESSION_TTL.total_seconds()),
        path="/",
    )
    response.set_cookie(
        "nexus_csrf",
        csrf,
        httponly=False,
        secure=COOKIE_SECURE,
        samesite="strict",
        max_age=int(SESSION_TTL.total_seconds()),
        path="/",
    )
    response.delete_cookie("nexus_pre_csrf", path="/")
    return csrf


@app.middleware("http")
async def csrf_guard(request: Request, call_next):
    if (
        request.method in {"POST", "PUT", "PATCH", "DELETE"}
        and request.url.path != "/api/gateway/execute"
        and not (request.url.path == "/mcp" or request.url.path.startswith("/mcp/"))
    ):
        if request.url.path in {
            "/api/auth/login",
            "/api/auth/register",
            "/api/auth/password-reset/request",
            "/api/auth/password-reset/confirm",
        }:
            cookie_token = request.cookies.get("nexus_pre_csrf")
        else:
            cookie_token = request.cookies.get("nexus_csrf")
        header_token = request.headers.get("x-csrf-token", "")
        if (
            not cookie_token
            or not header_token
            or not compare_digest(cookie_token, header_token)
        ):
            response = JSONResponse(
                status_code=403, content={"detail": "CSRF verification failed"}
            )
        else:
            response = await call_next(request)
    else:
        response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault(
        "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
    )
    return response


class RegisterIn(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=12, max_length=256)
    organization_name: str = Field(min_length=2, max_length=120)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str):
        email = value.strip().lower()
        if email.count("@") != 1 or "." not in email.rsplit("@", 1)[-1]:
            raise ValueError("Enter a valid email address")
        return email

    @field_validator("organization_name")
    @classmethod
    def clean_organization_name(cls, value: str):
        name = value.strip()
        if len(name) < 2:
            raise ValueError(
                "Organization name must contain at least two non-space characters"
            )
        return name


class LoginIn(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=256)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str):
        email = value.strip().lower()
        if email.count("@") != 1 or "." not in email.rsplit("@", 1)[-1]:
            raise ValueError("Enter a valid email address")
        return email


class PasswordResetRequestIn(BaseModel):
    email: str = Field(min_length=3, max_length=254)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str):
        email = value.strip().lower()
        if email.count("@") != 1 or "." not in email.rsplit("@", 1)[-1]:
            raise ValueError("Enter a valid email address")
        return email


class PasswordResetConfirmIn(BaseModel):
    token: str = Field(min_length=32, max_length=128)
    password: str = Field(min_length=12, max_length=256)


class MemberIn(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    role: str = Field(
        pattern="^(Owner|Administrator|Developer|Security Analyst|Viewer)$"
    )

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str):
        email = value.strip().lower()
        if email.count("@") != 1 or "." not in email.rsplit("@", 1)[-1]:
            raise ValueError("Enter a valid email address")
        return email


class MemberRoleIn(BaseModel):
    role: str = Field(
        pattern="^(Owner|Administrator|Developer|Security Analyst|Viewer)$"
    )


def audit(
    db: Session, org: str, event_type: str, payload: dict[str, Any]
) -> AuditEvent:
    if db.get_bind().dialect.name == "postgresql":
        db.execute(
            text("SELECT pg_advisory_xact_lock(hashtext(:organization_id)::bigint)"),
            {"organization_id": org},
        )
    latest = db.scalar(
        select(AuditEvent)
        .where(AuditEvent.organization_id == org)
        .order_by(AuditEvent.created_at.desc())
        .limit(1)
    )
    previous = latest.event_hash if latest else "0" * 64
    canonical = json.dumps(
        {
            "organization_id": org,
            "event_type": event_type,
            "payload": payload,
            "previous_hash": previous,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    event = AuditEvent(
        id=str(uuid.uuid4()),
        organization_id=org,
        event_type=event_type,
        payload=json.dumps(payload),
        previous_hash=previous,
        event_hash=hashlib.sha256(canonical.encode()).hexdigest(),
    )
    db.add(event)
    notification_kind = {
        "agent.created": ("Agent registered", "info"),
        "organization.updated": ("Organization settings changed", "info"),
        "agent.revoked": ("Agent revoked", "critical"),
        "agent.credentials_rotated": ("Agent credentials rotated", "warning"),
        "policy.created": ("Policy created", "info"),
        "policy.updated": ("Policy changed", "warning"),
        "approval.requested": ("Approval requested", "warning"),
        "approval.decided": ("Approval decided", "info"),
        "approval.expired": ("Approval expired", "warning"),
        "ledger.transfer": ("Simulated transfer recorded", "info"),
        "task.failed": ("Task execution failed", "critical"),
        "execution.failed": ("Execution failed", "critical"),
        "security.incident": ("Security incident recorded", "critical"),
    }.get(event_type)
    if event_type == "gateway.decision" and payload.get("decision") == "DENY":
        notification_kind = ("Gateway action denied", "critical")
    if notification_kind:
        title, severity = notification_kind
        safe_reference = next(
            (
                f"{field}: {str(payload[field])[:80]}"
                for field in (
                    "agent_id",
                    "policy_id",
                    "approval_id",
                    "task_id",
                    "request_id",
                )
                if payload.get(field)
            ),
            event_type.replace(".", " "),
        )
        members = db.scalars(
            select(Membership.user_id).where(Membership.organization_id == org)
        ).all()
        for user_id in members:
            db.add(
                Notification(
                    organization_id=org,
                    user_id=user_id,
                    event_id=event.id,
                    event_type=event_type,
                    title=title,
                    summary=safe_reference,
                    severity=severity,
                )
            )
    return event


def policy_decision(
    agent_status: str,
    action: str,
    resource: str,
    approval: Approval | None,
    amount_minor: int | None = None,
) -> dict[str, str]:
    if agent_status != "active":
        return {"decision": "DENY", "reason_code": "AGENT_REVOKED"}
    if action in {"transfer", "external_write", "delete"}:
        if (
            approval
            and approval.status == "approved"
            and approval.action == action
            and approval.resource == resource
            and approval.amount_minor == amount_minor
        ):
            return {"decision": "ALLOW", "reason_code": "APPROVAL_VERIFIED"}
        return {"decision": "REQUIRE_APPROVAL", "reason_code": "SENSITIVE_ACTION"}
    if action in {"read", "list", "inspect"}:
        return {"decision": "ALLOW", "reason_code": "ACTIVE_AGENT_READ_ACTION"}
    return {"decision": "DENY", "reason_code": "ACTION_NOT_ALLOWLISTED"}


def evaluate_policy_engine(
    agent_status: str,
    action: str,
    resource: str,
    approval: Approval | None,
    amount_minor: int | None = None,
) -> dict[str, str]:
    if not OPA_URL:
        return policy_decision(agent_status, action, resource, approval, amount_minor)
    approval_verified = bool(
        approval
        and approval.status == "approved"
        and approval.action == action
        and approval.resource == resource
        and approval.amount_minor == amount_minor
    )
    payload = json.dumps(
        {
            "input": {
                "agent_status": agent_status,
                "action": action,
                "resource": resource,
                "amount_minor": amount_minor,
                "approval_verified": approval_verified,
            }
        }
    ).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if OPA_BEARER_TOKEN:
        headers["Authorization"] = f"Bearer {OPA_BEARER_TOKEN}"
    request = urllib.request.Request(
        f"{OPA_URL.rstrip('/')}/v1/data/nexus/decision",
        data=payload,
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=3) as response:
            document = json.loads(response.read())
    except Exception as error:
        raise HTTPException(503, "Policy engine is unavailable") from error
    result = document.get("result")
    if (
        not isinstance(result, dict)
        or result.get("decision") not in {"ALLOW", "DENY", "REQUIRE_APPROVAL"}
        or not isinstance(result.get("reason_code"), str)
    ):
        raise HTTPException(503, "Policy engine returned an invalid decision")
    return {"decision": result["decision"], "reason_code": result["reason_code"]}


def evaluate_organization_policies(
    db: Session,
    organization_id: str,
    baseline: dict[str, str],
    action: str,
    resource: str,
    amount_minor: int | None,
) -> dict[str, str]:
    policies = db.scalars(
        select(Policy)
        .where(
            Policy.organization_id == organization_id,
            Policy.enabled.is_(True),
        )
        .order_by(Policy.created_at, Policy.id)
    ).all()
    for policy in policies:
        if policy.action != action:
            continue
        if policy.resource_prefix != "*" and not resource.startswith(
            policy.resource_prefix
        ):
            continue
        if policy.max_amount_minor is not None and (
            amount_minor is None or amount_minor <= policy.max_amount_minor
        ):
            continue
        return {
            "decision": "DENY",
            "reason_code": "POLICY_DENY",
            "policy_id": policy.id,
        }
    return baseline


CAPABILITY_ACTIONS = {
    "read",
    "list",
    "inspect",
    "transfer",
    "external_write",
    "delete",
    "delegate",
}
POLICY_ACTIONS = {
    "read",
    "list",
    "inspect",
    "transfer",
    "external_write",
    "delete",
}


def _urlsafe_signature(payload: bytes, private_key: Ed25519PrivateKey) -> str:
    return (
        base64.urlsafe_b64encode(private_key.sign(payload)).decode("ascii").rstrip("=")
    )


def _verify_signature(payload: bytes, signature: str, public_key) -> None:
    try:
        signature_bytes = base64.urlsafe_b64decode(
            signature + "=" * (-len(signature) % 4)
        )
        public_key.verify(signature_bytes, payload)
    except (ValueError, TypeError, InvalidSignature) as error:
        raise HTTPException(401, "Invalid agent signature") from error


def agent_request_payload(
    org: str,
    agent_id: str,
    action: str,
    resource: str,
    amount_minor: int | None,
    approval_id: str | None,
    capability_id: str,
    request_id: str,
    nonce: str,
    timestamp: int,
) -> bytes:
    value = {
        "organization_id": org,
        "agent_id": agent_id,
        "action": action,
        "resource": resource,
        "amount_minor": amount_minor,
        "approval_id": approval_id,
        "capability_id": capability_id,
        "request_id": request_id,
        "nonce": nonce,
        "timestamp": timestamp,
    }
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def capability_payload(
    org: str,
    cap_id: str,
    subject_agent_id: str,
    issuer_agent_id: str | None,
    parent_id: str | None,
    actions: list[str],
    resources: list[str],
    amount_limit_minor: int | None,
    expires_at: datetime,
    audience: str,
    signed_nonce: str | None = None,
    signed_timestamp: int | None = None,
) -> bytes:
    expiry = (
        expires_at.replace(tzinfo=UTC)
        if expires_at.tzinfo is None
        else expires_at.astimezone(UTC)
    )
    value = {
        "organization_id": org,
        "id": cap_id,
        "subject_agent_id": subject_agent_id,
        "issuer_agent_id": issuer_agent_id,
        "parent_id": parent_id,
        "actions": sorted(set(actions)),
        "resources": sorted(set(resources)),
        "amount_limit_minor": amount_limit_minor,
        "expires_at": expiry.isoformat(),
        "audience": audience,
        "signed_nonce": signed_nonce,
        "signed_timestamp": signed_timestamp,
    }
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def consume_agent_nonce(
    db: Session, org: str, agent_id: str, nonce: str, request_id: str
) -> None:
    if redis_client is not None:
        key = f"nexus:nonce:{org}:{agent_id}:{nonce}"
        try:
            stored = redis_client.set(
                key, request_id, nx=True, ex=AGENT_SIGNATURE_WINDOW_SECONDS * 2
            )
        except Exception as error:
            raise HTTPException(
                503, "Replay protection storage is unavailable"
            ) from error
        if not stored:
            raise HTTPException(409, "Agent request nonce has already been used")
        return
    cutoff = datetime.now(UTC) - timedelta(seconds=AGENT_SIGNATURE_WINDOW_SECONDS * 2)
    db.execute(
        delete(AgentNonce).where(
            AgentNonce.organization_id == org,
            AgentNonce.agent_id == agent_id,
            AgentNonce.created_at < cutoff,
        )
    )
    db.add(
        AgentNonce(
            id=str(uuid.uuid4()),
            organization_id=org,
            agent_id=agent_id,
            nonce=nonce,
            request_id=request_id,
        )
    )
    try:
        db.commit()
    except IntegrityError as error:
        db.rollback()
        raise HTTPException(409, "Agent request nonce has already been used") from error


def verify_agent_request(
    db: Session,
    org: str,
    agent: Agent,
    action: str,
    resource: str,
    amount_minor: int | None,
    approval_id: str | None,
    capability_id: str,
    request_id: str,
    nonce: str,
    timestamp: int,
    signature: str,
) -> None:
    if agent.status != "active":
        raise HTTPException(403, "Agent is not active")
    if (
        abs(int(datetime.now(UTC).timestamp()) - timestamp)
        > AGENT_SIGNATURE_WINDOW_SECONDS
    ):
        raise HTTPException(
            401, "Agent request timestamp is outside the allowed window"
        )
    try:
        public_key = serialization.load_pem_public_key(agent.public_key.encode("utf-8"))
    except (ValueError, TypeError) as error:
        raise HTTPException(401, "Agent public key is invalid") from error
    if not isinstance(public_key, Ed25519PublicKey):
        raise HTTPException(401, "Agent public key is invalid")
    signed = agent_request_payload(
        org,
        agent.id,
        action,
        resource,
        amount_minor,
        approval_id,
        capability_id,
        request_id,
        nonce,
        timestamp,
    )
    _verify_signature(signed, signature, public_key)
    consume_agent_nonce(db, org, agent.id, nonce, request_id)


def resource_scope_contains(parent_scope: str, child_scope: str) -> bool:
    if parent_scope == "*":
        return True
    if parent_scope == child_scope:
        return True
    if parent_scope.endswith("*"):
        prefix = parent_scope[:-1]
        if child_scope.endswith("*"):
            return child_scope[:-1].startswith(prefix)
        return child_scope.startswith(prefix)
    return False


def resource_is_allowed(scopes: list[str], resource: str) -> bool:
    return any(
        scope == "*" or resource_scope_contains(scope, resource) for scope in scopes
    )


def capability_attenuates(
    parent: Capability,
    child_actions: list[str],
    child_resources: list[str],
    child_amount: int | None,
    child_expiry: datetime,
    child_audience: str,
) -> bool:
    parent_actions = set(json.loads(parent.actions_json))
    if not set(child_actions).issubset(parent_actions):
        return False
    parent_resources = json.loads(parent.resources_json)
    if not all(
        any(resource_scope_contains(scope, child) for scope in parent_resources)
        for child in child_resources
    ):
        return False
    if parent.amount_limit_minor is not None and (
        child_amount is None or child_amount > parent.amount_limit_minor
    ):
        return False
    parent_expiry = parent.expires_at
    if parent_expiry is None:
        return False
    if parent_expiry.tzinfo is None:
        parent_expiry = parent_expiry.replace(tzinfo=UTC)
    if child_expiry.tzinfo is None:
        child_expiry = child_expiry.replace(tzinfo=UTC)
    if child_expiry > parent_expiry:
        return False
    return parent.audience == "*" or child_audience == parent.audience


def verify_capability_chain(
    db: Session, org: str, capability: Capability, visited: set[str] | None = None
) -> None:
    visited = visited or set()
    if (
        capability.id in visited
        or capability.organization_id != org
        or capability.revoked
    ):
        raise HTTPException(403, "Capability is invalid or revoked")
    visited.add(capability.id)
    now = datetime.now(UTC)
    expiry = (
        capability.expires_at.replace(tzinfo=UTC)
        if capability.expires_at and capability.expires_at.tzinfo is None
        else capability.expires_at
    )
    if not expiry or expiry <= now:
        raise HTTPException(403, "Capability has expired")
    actions = json.loads(capability.actions_json)
    resources = json.loads(capability.resources_json)
    payload = capability_payload(
        org,
        capability.id,
        capability.subject_agent_id,
        capability.issuer_agent_id,
        capability.parent_id,
        actions,
        resources,
        capability.amount_limit_minor,
        expiry,
        capability.audience,
        capability.signed_nonce,
        capability.signed_timestamp,
    )
    if capability.parent_id is None:
        if capability.issuer_agent_id is not None:
            raise HTTPException(403, "Root capability issuer is invalid")
        _verify_signature(payload, capability.signature, CAPABILITY_ROOT_PUBLIC_KEY)
        return
    if not capability.issuer_agent_id:
        raise HTTPException(403, "Delegated capability issuer is missing")
    parent = db.scalar(
        select(Capability)
        .where(Capability.id == capability.parent_id, Capability.organization_id == org)
        .with_for_update()
    )
    issuer = db.scalar(
        select(Agent).where(
            Agent.id == capability.issuer_agent_id,
            Agent.organization_id == org,
            Agent.status == "active",
        )
    )
    if not parent or not issuer or parent.subject_agent_id != issuer.id:
        raise HTTPException(403, "Delegation chain is invalid")
    verify_capability_chain(db, org, parent, visited)
    parent_actions = json.loads(parent.actions_json)
    parent_resources = json.loads(parent.resources_json)
    if "delegate" not in parent_actions or not resource_is_allowed(
        parent_resources, f"capability:{parent.id}"
    ):
        raise HTTPException(403, "Parent capability does not permit delegation")
    if not capability_attenuates(
        parent,
        actions,
        resources,
        capability.amount_limit_minor,
        expiry,
        capability.audience,
    ):
        raise HTTPException(403, "Delegated authority exceeds its parent capability")
    try:
        issuer_public_key = serialization.load_pem_public_key(
            issuer.public_key.encode("utf-8")
        )
    except (ValueError, TypeError) as error:
        raise HTTPException(401, "Delegator public key is invalid") from error
    _verify_signature(payload, capability.signature, issuer_public_key)


def authorized_capability(
    db: Session,
    org: str,
    cap_id: str,
    agent_id: str,
    action: str,
    resource: str,
    amount_minor: int | None,
    audience: str = "nexus-gateway",
) -> Capability:
    capability = db.scalar(
        select(Capability)
        .where(Capability.id == cap_id, Capability.organization_id == org)
        .with_for_update()
    )
    if not capability:
        raise HTTPException(403, "Capability not found")
    verify_capability_chain(db, org, capability)
    actions = json.loads(capability.actions_json)
    resources = json.loads(capability.resources_json)
    if (
        capability.subject_agent_id != agent_id
        or action not in actions
        or not resource_is_allowed(resources, resource)
    ):
        raise HTTPException(403, "Capability does not authorize this agent action")
    if capability.audience not in {"*", audience}:
        raise HTTPException(403, "Capability audience mismatch")
    if capability.amount_limit_minor is not None and (
        amount_minor is None or amount_minor > capability.amount_limit_minor
    ):
        raise HTTPException(403, "Capability amount limit exceeded")
    return capability


class AgentIn(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    description: str = Field(default="", max_length=2000)


class DecisionIn(BaseModel):
    agent_id: str
    action: str = Field(min_length=1, max_length=100)
    resource: str = Field(min_length=1, max_length=240)
    amount_minor: int | None = Field(default=None, ge=0)
    approval_id: str | None = None


class PolicyIn(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    description: str = Field(default="", max_length=2000)
    action: str = Field(min_length=1, max_length=100)
    resource_prefix: str = Field(min_length=1, max_length=240)
    max_amount_minor: int | None = Field(default=None, ge=0, le=100_000_000)

    @field_validator("name", "action", "resource_prefix")
    @classmethod
    def trim_policy_fields(cls, value: str):
        value = value.strip()
        if not value:
            raise ValueError("Policy fields cannot be blank")
        return value


class PolicyUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=120)
    description: str | None = Field(default=None, max_length=2000)
    action: str | None = Field(default=None, min_length=1, max_length=100)
    resource_prefix: str | None = Field(default=None, min_length=1, max_length=240)
    max_amount_minor: int | None = Field(default=None, ge=0, le=100_000_000)
    enabled: bool | None = None

    @field_validator("name", "action", "resource_prefix")
    @classmethod
    def trim_policy_updates(cls, value: str | None):
        if value is None:
            return value
        value = value.strip()
        if not value:
            raise ValueError("Policy fields cannot be blank")
        return value


class PolicyTestIn(BaseModel):
    action: str = Field(min_length=1, max_length=100)
    resource: str = Field(min_length=1, max_length=240)
    amount_minor: int | None = Field(default=None, ge=0, le=100_000_000)


class OrganizationUpdate(BaseModel):
    name: str = Field(min_length=2, max_length=120)

    @field_validator("name")
    @classmethod
    def trim_organization_name(cls, value: str):
        value = value.strip()
        if not value:
            raise ValueError("Organization name cannot be blank")
        return value


class ApprovalIn(BaseModel):
    agent_id: str
    action: str
    resource: str
    amount_minor: int | None = Field(default=None, ge=0)
    reason: str = Field(default="", max_length=2000)


class ApprovalDecision(BaseModel):
    decision: str = Field(pattern="^(approved|rejected)$")


class WalletIn(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    opening_balance_minor: int = Field(default=0, ge=0, le=100_000_000)


class TransferIn(BaseModel):
    amount_minor: int = Field(gt=0, le=100_000_000)
    idempotency_key: str = Field(min_length=8, max_length=120)
    agent_id: str
    approval_id: str
    capability_id: str
    nonce: str = Field(min_length=16, max_length=128)
    timestamp: int
    signature: str = Field(min_length=80, max_length=128)


class CapabilityIn(BaseModel):
    id: str = Field(
        default_factory=lambda: str(uuid.uuid4()), min_length=36, max_length=36
    )
    subject_agent_id: str
    issuer_agent_id: str | None = None
    parent_id: str | None = None
    actions: list[str] = Field(min_length=1, max_length=12)
    resources: list[str] = Field(min_length=1, max_length=64)
    amount_limit_minor: int | None = Field(default=None, ge=0, le=100_000_000)
    expires_at: datetime
    audience: str = Field(default="nexus-gateway", min_length=1, max_length=120)
    nonce: str | None = Field(default=None, min_length=16, max_length=128)
    timestamp: int | None = None
    signature: str | None = Field(default=None, min_length=80, max_length=128)

    @field_validator("id")
    @classmethod
    def valid_capability_id(cls, value: str):
        return str(uuid.UUID(value))

    @field_validator("actions")
    @classmethod
    def valid_actions(cls, values: list[str]):
        if len(values) != len(set(values)) or not set(values).issubset(
            CAPABILITY_ACTIONS
        ):
            raise ValueError("Capability actions must be unique supported actions")
        return values

    @field_validator("resources")
    @classmethod
    def valid_resources(cls, values: list[str]):
        if len(values) != len(set(values)) or any(
            not value.strip() or len(value) > 240 for value in values
        ):
            raise ValueError("Capability resources must be unique non-empty scopes")
        return [value.strip() for value in values]


class AgentActionIn(BaseModel):
    organization_id: str = Field(min_length=1, max_length=36)
    agent_id: str
    capability_id: str
    action: str = Field(min_length=1, max_length=100)
    resource: str = Field(min_length=1, max_length=240)
    amount_minor: int | None = Field(default=None, ge=0, le=100_000_000)
    approval_id: str | None = None
    request_id: str = Field(min_length=8, max_length=128)
    nonce: str = Field(min_length=16, max_length=128)
    timestamp: int
    signature: str = Field(min_length=80, max_length=128)


class MemoryIn(BaseModel):
    content: str = Field(min_length=1, max_length=10000)


class TaskIn(BaseModel):
    title: str = Field(min_length=2, max_length=160)
    instructions: str = Field(min_length=1, max_length=10000)
    assigned_agent_id: str | None = None


def get_agent(db: Session, org: str, agent_id: str) -> Agent:
    agent = db.scalar(
        select(Agent).where(Agent.id == agent_id, Agent.organization_id == org)
    )
    if not agent:
        raise HTTPException(404, "Agent not found")
    return agent


def _capability_view(capability: Capability) -> dict[str, Any]:
    return {
        "id": capability.id,
        "subject_agent_id": capability.subject_agent_id,
        "issuer_agent_id": capability.issuer_agent_id,
        "parent_id": capability.parent_id,
        "actions": json.loads(capability.actions_json),
        "resources": json.loads(capability.resources_json),
        "amount_limit_minor": capability.amount_limit_minor,
        "expires_at": capability.expires_at.isoformat()
        if capability.expires_at
        else None,
        "audience": capability.audience,
        "signature": capability.signature,
        "revoked": capability.revoked,
    }


def _consume_capability_descendants(db: Session, org: str, cap_id: str) -> int:
    capability = db.scalar(
        select(Capability).where(
            Capability.id == cap_id, Capability.organization_id == org
        )
    )
    if not capability:
        raise HTTPException(404, "Capability not found")
    pending = [capability.id]
    seen: set[str] = set()
    while pending:
        parent_id = pending.pop()
        if parent_id in seen:
            continue
        seen.add(parent_id)
        descendants = db.scalars(
            select(Capability).where(
                Capability.organization_id == org, Capability.parent_id == parent_id
            )
        ).all()
        pending.extend(child.id for child in descendants)
    rows = db.scalars(
        select(Capability).where(
            Capability.id.in_(seen), Capability.organization_id == org
        )
    ).all()
    changed = 0
    for row in rows:
        if not row.revoked:
            row.revoked = True
            changed += 1
    return changed


def _approved_transfer(
    db: Session,
    org: str,
    agent_id: str,
    wallet_id: str,
    amount_minor: int,
    approval_id: str | None,
) -> Approval | None:
    if not approval_id:
        return None
    now = datetime.now(UTC)
    return db.scalar(
        select(Approval).where(
            Approval.id == approval_id,
            Approval.organization_id == org,
            Approval.agent_id == agent_id,
            Approval.action == "transfer",
            Approval.resource == f"wallet:{wallet_id}",
            Approval.amount_minor == amount_minor,
            Approval.status == "approved",
            Approval.expires_at > now,
        )
    )


def _execute_transfer(
    db: Session,
    org: str,
    agent: Agent,
    wallet_id: str,
    amount_minor: int,
    approval: Approval,
    request_id: str,
    actor_user_id: str | None = None,
) -> dict[str, Any]:
    wallet = db.scalar(
        select(Wallet)
        .where(Wallet.id == wallet_id, Wallet.organization_id == org)
        .with_for_update()
    )
    if not wallet:
        raise HTTPException(404, "Wallet not found")
    existing = db.scalar(
        select(LedgerEntry).where(LedgerEntry.idempotency_key == request_id)
    )
    if existing:
        if (
            existing.organization_id != org
            or existing.agent_id != agent.id
            or existing.wallet_id != wallet.id
            or existing.amount_minor != -amount_minor
        ):
            raise HTTPException(
                409, "Request ID was already used for a different transfer"
            )
        return {
            "decision": "ALLOW",
            "reason_code": "IDEMPOTENT_REPLAY",
            "entry_id": existing.id,
            "wallet_id": wallet.id,
            "amount_minor": amount_minor,
            "replayed": True,
        }
    if wallet.balance_minor < amount_minor:
        raise HTTPException(409, "Insufficient simulated balance")
    wallet.balance_minor -= amount_minor
    entry = LedgerEntry(
        id=str(uuid.uuid4()),
        organization_id=org,
        wallet_id=wallet.id,
        agent_id=agent.id,
        amount_minor=-amount_minor,
        idempotency_key=request_id,
    )
    db.add(entry)
    audit(
        db,
        org,
        "ledger.transfer",
        {
            "entry_id": entry.id,
            "wallet_id": wallet.id,
            "agent_id": agent.id,
            "amount_minor": amount_minor,
            "approval_id": approval.id,
            "actor_user_id": actor_user_id,
        },
    )
    db.commit()
    return {
        "decision": "ALLOW",
        "reason_code": "TRANSFER_EXECUTED",
        "entry_id": entry.id,
        "wallet_id": wallet.id,
        "amount_minor": amount_minor,
        "replayed": False,
    }


def _issue_capability(
    body: CapabilityIn, principal: Principal, db: Session
) -> Capability:
    org = principal.organization_id
    subject = get_agent(db, org, body.subject_agent_id)
    if subject.status != "active":
        raise HTTPException(403, "Capabilities cannot be issued to an inactive agent")
    now = datetime.now(UTC)
    expiry = (
        body.expires_at.replace(tzinfo=UTC)
        if body.expires_at.tzinfo is None
        else body.expires_at.astimezone(UTC)
    )
    if expiry <= now or expiry > now + timedelta(days=90):
        raise HTTPException(
            422, "Capability expiration must be within the next 90 days"
        )
    actions = sorted(set(body.actions))
    resources = sorted(set(body.resources))
    signature = ""
    signed_nonce = None
    signed_timestamp = None
    if body.parent_id is None:
        if body.issuer_agent_id is not None:
            raise HTTPException(422, "A root capability cannot name an agent issuer")
        payload = capability_payload(
            org,
            body.id,
            subject.id,
            None,
            None,
            actions,
            resources,
            body.amount_limit_minor,
            expiry,
            body.audience,
        )
        signature = _urlsafe_signature(payload, CAPABILITY_SIGNER)
    else:
        if (
            not body.issuer_agent_id
            or not body.nonce
            or body.timestamp is None
            or not body.signature
        ):
            raise HTTPException(
                422,
                "Delegated capabilities require an issuer, signature, timestamp, and nonce",
            )
        parent = db.scalar(
            select(Capability).where(
                Capability.id == body.parent_id, Capability.organization_id == org
            )
        )
        if not parent:
            raise HTTPException(404, "Parent capability not found")
        verify_capability_chain(db, org, parent)
        issuer = get_agent(db, org, body.issuer_agent_id)
        if issuer.id != parent.subject_agent_id or issuer.status != "active":
            raise HTTPException(
                403, "Only the parent capability subject can delegate it"
            )
        parent_actions = json.loads(parent.actions_json)
        parent_resources = json.loads(parent.resources_json)
        if "delegate" not in parent_actions or not resource_is_allowed(
            parent_resources, f"capability:{parent.id}"
        ):
            raise HTTPException(403, "Parent capability does not permit delegation")
        if not capability_attenuates(
            parent, actions, resources, body.amount_limit_minor, expiry, body.audience
        ):
            raise HTTPException(
                403, "Delegated authority exceeds its parent capability"
            )
        if abs(int(now.timestamp()) - body.timestamp) > AGENT_SIGNATURE_WINDOW_SECONDS:
            raise HTTPException(
                401, "Delegation timestamp is outside the allowed window"
            )
        payload = capability_payload(
            org,
            body.id,
            subject.id,
            issuer.id,
            parent.id,
            actions,
            resources,
            body.amount_limit_minor,
            expiry,
            body.audience,
            body.nonce,
            body.timestamp,
        )
        issuer_key = serialization.load_pem_public_key(
            issuer.public_key.encode("utf-8")
        )
        _verify_signature(payload, body.signature, issuer_key)
        consume_agent_nonce(db, org, issuer.id, body.nonce, body.id)
        signature = body.signature
        signed_nonce = body.nonce
        signed_timestamp = body.timestamp
    capability = Capability(
        id=body.id,
        organization_id=org,
        subject_agent_id=subject.id,
        issuer_agent_id=body.issuer_agent_id,
        parent_id=body.parent_id,
        actions_json=json.dumps(actions),
        resources_json=json.dumps(resources),
        amount_limit_minor=body.amount_limit_minor,
        expires_at=expiry,
        audience=body.audience,
        signature=signature,
        signed_nonce=signed_nonce,
        signed_timestamp=signed_timestamp,
    )
    db.add(capability)
    audit(
        db,
        org,
        "capability.issued",
        {
            "capability_id": capability.id,
            "subject_agent_id": subject.id,
            "parent_id": capability.parent_id,
            "actions": actions,
            "resources": resources,
            "actor_user_id": principal.user_id,
        },
    )
    db.commit()
    return capability


@app.get("/health")
def health():
    return {"status": "ok", "service": "nexus-api"}


@app.get("/health/ready")
def readiness():
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        if redis_client is not None:
            redis_client.ping()
        if OPA_URL:
            with urllib.request.urlopen(
                f"{OPA_URL.rstrip('/')}/health", timeout=2
            ) as response:
                if response.status != 200:
                    raise RuntimeError("OPA is unhealthy")
    except Exception as error:
        raise HTTPException(503, "A required service is unavailable") from error
    return {"status": "ready", "service": "nexus-api"}


@app.get("/api/auth/csrf")
def csrf_token(response: Response):
    token = secrets.token_urlsafe(32)
    response.set_cookie(
        "nexus_pre_csrf",
        token,
        httponly=False,
        secure=COOKIE_SECURE,
        samesite="strict",
        max_age=900,
        path="/",
    )
    return {"csrf_token": token}


@app.post("/api/auth/register", status_code=201)
def register(body: RegisterIn, response: Response, db: Session = Depends(db_session)):
    email = body.email.strip().lower()
    if db.scalar(select(User).where(User.email == email)):
        raise HTTPException(409, "An account with this email already exists")
    organization = Organization(
        id=str(uuid.uuid4()), name=body.organization_name.strip()
    )
    user = User(
        id=str(uuid.uuid4()),
        email=email,
        password_hash=password_hash.hash(body.password),
    )
    membership = Membership(
        id=str(uuid.uuid4()),
        user_id=user.id,
        organization_id=organization.id,
        role="Owner",
    )
    db.add_all([organization, user, membership])
    try:
        db.flush()
        csrf = _issue_session(user, organization.id, db, response)
    except IntegrityError as error:
        db.rollback()
        raise HTTPException(409, "An account with this email already exists") from error
    except Exception:
        db.rollback()
        raise
    return {
        "user_id": user.id,
        "email": email,
        "organization_id": organization.id,
        "organization_name": organization.name,
        "role": "Owner",
        "csrf_token": csrf,
    }


@app.post("/api/auth/login")
def login(body: LoginIn, response: Response, db: Session = Depends(db_session)):
    email = body.email.strip().lower()
    attempts = record_login_attempt(email)
    if attempts > AUTH_LOGIN_LIMIT:
        raise HTTPException(
            429,
            "Too many login attempts. Try again in 15 minutes.",
            headers={"Retry-After": str(AUTH_LOGIN_WINDOW_SECONDS)},
        )
    user = db.scalar(select(User).where(User.email == email))
    if (
        not user
        or not user.active
        or not password_hash.verify(body.password, user.password_hash)
    ):
        raise HTTPException(401, "Email or password is incorrect")
    clear_login_attempts(email)
    membership = db.scalar(
        select(Membership)
        .where(Membership.user_id == user.id)
        .order_by(Membership.id)
        .limit(1)
    )
    if not membership:
        raise HTTPException(403, "No organization membership is available")
    organization = db.get(Organization, membership.organization_id)
    csrf = _issue_session(user, membership.organization_id, db, response)
    return {
        "user_id": user.id,
        "email": user.email,
        "organization_id": membership.organization_id,
        "organization_name": organization.name if organization else "",
        "role": membership.role,
        "csrf_token": csrf,
    }


def send_password_reset_email(recipient: str, raw_token: str) -> None:
    message = EmailMessage()
    message["Subject"] = "Reset your NEXUS password"
    message["From"] = SMTP_FROM
    message["To"] = recipient
    url = f"{FRONTEND_ORIGIN.rstrip('/')}/reset-password#token={raw_token}"
    message.set_content(
        f"Use this one-time link to reset your NEXUS password. It expires in 30 minutes.\n\n{url}\n\nIf you did not request this, ignore this email."
    )
    with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=10) as smtp:
        smtp.starttls()
        if SMTP_USERNAME:
            smtp.login(SMTP_USERNAME, SMTP_PASSWORD)
        smtp.send_message(message)


@app.post("/api/auth/password-reset/request", status_code=202)
def request_password_reset(
    body: PasswordResetRequestIn, db: Session = Depends(db_session)
):
    email = body.email.strip().lower()
    attempts = record_login_attempt(f"password-reset:{email}")
    if attempts > AUTH_LOGIN_LIMIT:
        return {"message": "If an active account matches, a reset link will be sent."}
    user = db.scalar(select(User).where(User.email == email, User.active.is_(True)))
    if user and SMTP_HOST:
        now = datetime.now(UTC)
        previous = db.scalars(
            select(PasswordResetToken).where(
                PasswordResetToken.user_id == user.id,
                PasswordResetToken.used_at.is_(None),
            )
        ).all()
        for token in previous:
            token.used_at = now
        raw_token = secrets.token_urlsafe(32)
        reset = PasswordResetToken(
            id=str(uuid.uuid4()),
            user_id=user.id,
            token_hash=_hash_secret(raw_token),
            expires_at=now + timedelta(minutes=30),
        )
        db.add(reset)
        db.commit()
        try:
            send_password_reset_email(user.email, raw_token)
        except (OSError, smtplib.SMTPException):
            reset.used_at = datetime.now(UTC)
            db.commit()
    return {"message": "If an active account matches, a reset link will be sent."}


@app.post("/api/auth/password-reset/confirm")
def confirm_password_reset(
    body: PasswordResetConfirmIn, db: Session = Depends(db_session)
):
    reset = db.scalar(
        select(PasswordResetToken)
        .where(
            PasswordResetToken.token_hash == _hash_secret(body.token),
            PasswordResetToken.used_at.is_(None),
        )
        .with_for_update()
    )
    now = datetime.now(UTC)
    if not reset:
        raise HTTPException(400, "Reset link is invalid or expired")
    expiry = (
        reset.expires_at.replace(tzinfo=UTC)
        if reset.expires_at.tzinfo is None
        else reset.expires_at
    )
    if expiry <= now:
        reset.used_at = now
        db.commit()
        raise HTTPException(400, "Reset link is invalid or expired")
    user = db.get(User, reset.user_id)
    if not user or not user.active:
        reset.used_at = now
        db.commit()
        raise HTTPException(400, "Reset link is invalid or expired")
    user.password_hash = password_hash.hash(body.password)
    reset.used_at = now
    sessions = db.scalars(
        select(AuthSession).where(
            AuthSession.user_id == user.id, AuthSession.revoked.is_(False)
        )
    ).all()
    for session in sessions:
        session.revoked = True
    db.commit()
    return {
        "ok": True,
        "message": "Password updated. Sign in again with the new password.",
    }


@app.get("/api/auth/me")
def me(
    principal: Principal = Depends(current_principal), db: Session = Depends(db_session)
):
    organization = db.get(Organization, principal.organization_id)
    return {
        "user_id": principal.user_id,
        "email": principal.email,
        "organization_id": principal.organization_id,
        "organization_name": organization.name if organization else "",
        "role": principal.role,
    }


@app.post("/api/auth/logout")
def logout(
    response: Response,
    principal: Principal = Depends(current_principal),
    db: Session = Depends(db_session),
):
    session = db.get(AuthSession, principal.session_id)
    if session:
        session.revoked = True
        db.commit()
    response.delete_cookie("nexus_session", path="/")
    response.delete_cookie("nexus_csrf", path="/")
    response.delete_cookie("nexus_pre_csrf", path="/")
    return {"ok": True}


@app.patch("/api/organization")
def update_organization(
    body: OrganizationUpdate,
    org: str = Depends(tenant),
    db: Session = Depends(db_session),
    principal: Principal = Depends(require_roles("Owner")),
):
    if principal.role != "Owner":
        raise HTTPException(403, "Only the organization Owner can rename it")
    set_organization_context(db, org)
    organization = db.scalar(
        select(Organization).where(Organization.id == org).with_for_update()
    )
    if not organization:
        raise HTTPException(404, "Organization not found")
    organization.name = body.name
    audit(
        db,
        org,
        "organization.updated",
        {"actor_user_id": principal.user_id},
    )
    db.commit()
    return {"id": organization.id, "name": organization.name}


@app.get("/api/members")
def list_members(org: str = Depends(tenant), db: Session = Depends(db_session)):
    rows = db.execute(
        select(Membership, User)
        .join(User, User.id == Membership.user_id)
        .where(Membership.organization_id == org)
        .order_by(User.email)
    ).all()
    return [
        {"id": member.id, "user_id": user.id, "email": user.email, "role": member.role}
        for member, user in rows
    ]


@app.post("/api/members", status_code=201)
def add_member(
    body: MemberIn,
    principal: Principal = Depends(require_roles("Owner", "Administrator")),
    db: Session = Depends(db_session),
):
    email = body.email.strip().lower()
    user = db.scalar(select(User).where(User.email == email, User.active.is_(True)))
    if not user:
        raise HTTPException(
            404, "That email does not belong to an active NEXUS account"
        )
    if body.role == "Owner" and principal.role != "Owner":
        raise HTTPException(403, "Only an Owner can assign the Owner role")
    existing = db.scalar(
        select(Membership).where(
            Membership.user_id == user.id,
            Membership.organization_id == principal.organization_id,
        )
    )
    if existing:
        raise HTTPException(409, "This user is already a member")
    membership = Membership(
        id=str(uuid.uuid4()),
        user_id=user.id,
        organization_id=principal.organization_id,
        role=body.role,
    )
    db.add(membership)
    audit(
        db,
        principal.organization_id,
        "membership.created",
        {"actor_user_id": principal.user_id, "user_id": user.id, "role": body.role},
    )
    db.commit()
    return {
        "id": membership.id,
        "user_id": user.id,
        "email": user.email,
        "role": membership.role,
    }


@app.patch("/api/members/{membership_id}")
def update_member(
    membership_id: str,
    body: MemberRoleIn,
    principal: Principal = Depends(require_roles("Owner", "Administrator")),
    db: Session = Depends(db_session),
):
    if body.role == "Owner" and principal.role != "Owner":
        raise HTTPException(403, "Only an Owner can assign the Owner role")
    item = db.scalar(
        select(Membership).where(
            Membership.id == membership_id,
            Membership.organization_id == principal.organization_id,
        )
    )
    if not item:
        raise HTTPException(404, "Membership not found")
    if item.role == "Owner" and principal.role != "Owner":
        raise HTTPException(403, "Only an Owner can change another Owner's role")
    if item.role == "Owner" and body.role != "Owner":
        owner_count = len(
            db.scalars(
                select(Membership).where(
                    Membership.organization_id == principal.organization_id,
                    Membership.role == "Owner",
                )
            ).all()
        )
        if owner_count <= 1:
            raise HTTPException(409, "An organization must retain at least one Owner")
    item.role = body.role
    audit(
        db,
        principal.organization_id,
        "membership.role_changed",
        {
            "actor_user_id": principal.user_id,
            "user_id": item.user_id,
            "role": body.role,
        },
    )
    db.commit()
    return {"id": item.id, "role": item.role}


@app.delete("/api/members/{membership_id}", status_code=204)
def remove_member(
    membership_id: str,
    principal: Principal = Depends(require_roles("Owner", "Administrator")),
    db: Session = Depends(db_session),
):
    item = db.scalar(
        select(Membership).where(
            Membership.id == membership_id,
            Membership.organization_id == principal.organization_id,
        )
    )
    if not item:
        raise HTTPException(404, "Membership not found")
    if item.user_id == principal.user_id:
        raise HTTPException(409, "You cannot remove your own membership")
    if item.role == "Owner" and principal.role != "Owner":
        raise HTTPException(403, "Only an Owner can remove another Owner")
    if item.role == "Owner":
        owner_count = len(
            db.scalars(
                select(Membership).where(
                    Membership.organization_id == principal.organization_id,
                    Membership.role == "Owner",
                )
            ).all()
        )
        if owner_count <= 1:
            raise HTTPException(409, "An organization must retain at least one Owner")
    user_id = item.user_id
    db.delete(item)
    audit(
        db,
        principal.organization_id,
        "membership.removed",
        {"actor_user_id": principal.user_id, "user_id": user_id},
    )
    db.commit()


@app.get("/api/agents")
def list_agents(org: str = Depends(tenant), db: Session = Depends(db_session)):
    return [
        {
            "id": a.id,
            "name": a.name,
            "description": a.description,
            "status": a.status,
            "public_key": a.public_key,
            "created_at": a.created_at.isoformat(),
        }
        for a in db.scalars(select(Agent).where(Agent.organization_id == org)).all()
    ]


@app.get("/api/agents/{agent_id}")
def agent_detail(
    agent_id: str, org: str = Depends(tenant), db: Session = Depends(db_session)
):
    agent = get_agent(db, org, agent_id)
    capabilities = db.scalars(
        select(Capability).where(
            Capability.organization_id == org, Capability.subject_agent_id == agent.id
        )
    ).all()
    return {
        "id": agent.id,
        "name": agent.name,
        "description": agent.description,
        "status": agent.status,
        "public_key": agent.public_key,
        "created_at": agent.created_at.isoformat(),
        "capability_count": len(capabilities),
        "active_capability_count": sum(
            not capability.revoked
            and capability.expires_at is not None
            and capability.expires_at > datetime.now(UTC)
            for capability in capabilities
        ),
    }


@app.post("/api/agents", status_code=201)
def create_agent(
    body: AgentIn,
    org: str = Depends(tenant),
    db: Session = Depends(db_session),
    principal: Principal = Depends(
        require_roles("Owner", "Administrator", "Developer")
    ),
):
    private = Ed25519PrivateKey.generate()
    public_pem = (
        private.public_key()
        .public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        .decode()
    )
    private_pem = private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    agent = Agent(
        id=str(uuid.uuid4()),
        organization_id=org,
        name=body.name,
        description=body.description,
        public_key=public_pem,
    )
    db.add(agent)
    audit(
        db,
        org,
        "agent.created",
        {"agent_id": agent.id, "name": body.name, "actor_user_id": principal.user_id},
    )
    db.commit()
    return {
        "id": agent.id,
        "name": agent.name,
        "status": agent.status,
        "public_key": public_pem,
        "private_key_once": private_pem,
    }


@app.post("/api/agents/{agent_id}/rotate-credentials")
def rotate_agent_credentials(
    agent_id: str,
    org: str = Depends(tenant),
    db: Session = Depends(db_session),
    principal: Principal = Depends(
        require_roles("Owner", "Administrator", "Security Analyst")
    ),
):
    agent = get_agent(db, org, agent_id)
    if agent.status != "active":
        raise HTTPException(409, "Only active agents can rotate credentials")
    private = Ed25519PrivateKey.generate()
    public_pem = (
        private.public_key()
        .public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        .decode()
    )
    private_pem = private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    capabilities = db.scalars(
        select(Capability).where(
            Capability.organization_id == org,
            (Capability.subject_agent_id == agent.id)
            | (Capability.issuer_agent_id == agent.id),
            Capability.revoked.is_(False),
        )
    ).all()
    revoked_count = 0
    for capability in capabilities:
        revoked_count += _consume_capability_descendants(db, org, capability.id)
    agent.public_key = public_pem
    audit(
        db,
        org,
        "agent.credentials_rotated",
        {
            "agent_id": agent.id,
            "public_key_sha256": hashlib.sha256(public_pem.encode()).hexdigest(),
            "revoked_capability_count": revoked_count,
            "actor_user_id": principal.user_id,
        },
    )
    db.commit()
    return {
        "id": agent.id,
        "public_key": public_pem,
        "private_key_once": private_pem,
        "revoked_capability_count": revoked_count,
    }


@app.post("/api/agents/{agent_id}/revoke")
def revoke_agent(
    agent_id: str,
    org: str = Depends(tenant),
    db: Session = Depends(db_session),
    principal: Principal = Depends(
        require_roles("Owner", "Administrator", "Security Analyst")
    ),
):
    agent = get_agent(db, org, agent_id)
    agent.status = "revoked"
    caps = db.scalars(
        select(Capability).where(
            Capability.organization_id == org,
            Capability.subject_agent_id == agent.id,
            Capability.revoked.is_(False),
        )
    ).all()
    for cap in caps:
        _consume_capability_descendants(db, org, cap.id)
    audit(
        db,
        org,
        "agent.revoked",
        {"agent_id": agent.id, "actor_user_id": principal.user_id},
    )
    db.commit()
    return {"id": agent.id, "status": agent.status}


@app.get("/api/capabilities")
def list_capabilities(org: str = Depends(tenant), db: Session = Depends(db_session)):
    return [
        _capability_view(item)
        for item in db.scalars(
            select(Capability)
            .where(Capability.organization_id == org)
            .order_by(Capability.created_at.desc())
        ).all()
    ]


@app.post("/api/capabilities", status_code=201)
def create_capability(
    body: CapabilityIn,
    principal: Principal = Depends(
        require_roles("Owner", "Administrator", "Security Analyst")
    ),
    db: Session = Depends(db_session),
):
    capability = _issue_capability(body, principal, db)
    return _capability_view(capability)


@app.post("/api/capabilities/{capability_id}/revoke")
def revoke_capability(
    capability_id: str,
    principal: Principal = Depends(
        require_roles("Owner", "Administrator", "Security Analyst")
    ),
    db: Session = Depends(db_session),
):
    changed = _consume_capability_descendants(
        db, principal.organization_id, capability_id
    )
    audit(
        db,
        principal.organization_id,
        "capability.revoked",
        {
            "capability_id": capability_id,
            "revoked_count": changed,
            "actor_user_id": principal.user_id,
        },
    )
    db.commit()
    return {"id": capability_id, "revoked_count": changed}


def _read_agent_resource(
    db: Session, org: str, agent: Agent, action: str, resource: str
) -> dict[str, Any]:
    if action in {"read", "inspect"} and resource == f"agent:{agent.id}":
        return {
            "id": agent.id,
            "name": agent.name,
            "description": agent.description,
            "status": agent.status,
        }
    if action == "list" and resource == "wallets":
        return {
            "items": [
                {
                    "id": wallet.id,
                    "name": wallet.name,
                    "balance_minor": wallet.balance_minor,
                }
                for wallet in db.scalars(
                    select(Wallet).where(Wallet.organization_id == org)
                ).all()
            ]
        }
    if action in {"read", "inspect"} and resource.startswith("wallet:"):
        wallet_id = resource.removeprefix("wallet:")
        wallet = db.scalar(
            select(Wallet).where(Wallet.id == wallet_id, Wallet.organization_id == org)
        )
        if not wallet:
            raise HTTPException(404, "Wallet not found")
        return {
            "id": wallet.id,
            "name": wallet.name,
            "balance_minor": wallet.balance_minor,
        }
    raise HTTPException(403, "Gateway resource is not available for this action")


@app.post("/api/gateway/execute")
def gateway_execute(body: AgentActionIn, db: Session = Depends(db_session)):
    set_organization_context(db, body.organization_id)
    agent = db.scalar(
        select(Agent)
        .where(Agent.id == body.agent_id, Agent.organization_id == body.organization_id)
        .with_for_update()
    )
    if not agent:
        raise HTTPException(404, "Agent not found")
    org = body.organization_id
    verify_agent_request(
        db,
        org,
        agent,
        body.action,
        body.resource,
        body.amount_minor,
        body.approval_id,
        body.capability_id,
        body.request_id,
        body.nonce,
        body.timestamp,
        body.signature,
    )
    capability = authorized_capability(
        db,
        org,
        body.capability_id,
        agent.id,
        body.action,
        body.resource,
        body.amount_minor,
    )
    approval = (
        _approved_transfer(
            db,
            org,
            agent.id,
            body.resource.removeprefix("wallet:"),
            body.amount_minor or 0,
            body.approval_id,
        )
        if body.action == "transfer" and body.resource.startswith("wallet:")
        else None
    )
    decision = evaluate_policy_engine(
        agent.status, body.action, body.resource, approval, body.amount_minor
    )
    decision = evaluate_organization_policies(
        db, org, decision, body.action, body.resource, body.amount_minor
    )
    audit(
        db,
        org,
        "gateway.decision",
        {
            "agent_id": agent.id,
            "capability_id": capability.id,
            "request_id": body.request_id,
            "action": body.action,
            "resource": body.resource,
            **decision,
        },
    )
    if decision["decision"] != "ALLOW":
        db.commit()
        return {**decision, "request_id": body.request_id}
    if body.action == "transfer":
        if (
            not body.resource.startswith("wallet:")
            or not approval
            or body.amount_minor is None
        ):
            db.rollback()
            raise HTTPException(
                403, "Transfer requires an exact approved wallet amount"
            )
        result = _execute_transfer(
            db,
            org,
            agent,
            body.resource.removeprefix("wallet:"),
            body.amount_minor,
            approval,
            body.request_id,
        )
        return {**result, "request_id": body.request_id, "capability_id": capability.id}
    db.commit()
    result = _read_agent_resource(db, org, agent, body.action, body.resource)
    return {
        "decision": "ALLOW",
        "reason_code": "CAPABILITY_AND_POLICY_VERIFIED",
        "request_id": body.request_id,
        "capability_id": capability.id,
        "result": result,
    }


@app.post("/api/policy/evaluate")
def evaluate(
    body: DecisionIn,
    org: str = Depends(tenant),
    db: Session = Depends(db_session),
    principal: Principal = Depends(current_principal),
):
    agent = get_agent(db, org, body.agent_id)
    approval = (
        db.scalar(
            select(Approval).where(
                Approval.id == body.approval_id,
                Approval.organization_id == org,
                Approval.agent_id == agent.id,
                Approval.status == "approved",
                Approval.expires_at > datetime.now(UTC),
            )
        )
        if body.approval_id
        else None
    )
    result = evaluate_policy_engine(
        agent.status, body.action, body.resource, approval, body.amount_minor
    )
    result = evaluate_organization_policies(
        db, org, result, body.action, body.resource, body.amount_minor
    )
    audit(
        db,
        org,
        "policy.decision",
        {
            "agent_id": agent.id,
            "action": body.action,
            "resource": body.resource,
            "actor_user_id": principal.user_id,
            **result,
        },
    )
    db.commit()
    return result


def policy_view(policy: Policy) -> dict[str, Any]:
    return {
        "id": policy.id,
        "name": policy.name,
        "description": policy.description,
        "action": policy.action,
        "resource_prefix": policy.resource_prefix,
        "max_amount_minor": policy.max_amount_minor,
        "enabled": policy.enabled,
        "created_at": policy.created_at.isoformat(),
        "updated_at": policy.updated_at.isoformat(),
    }


def policy_matches(
    policy: Policy, action: str, resource: str, amount_minor: int | None
) -> bool:
    return (
        policy.action == action
        and (
            policy.resource_prefix == "*" or resource.startswith(policy.resource_prefix)
        )
        and (
            policy.max_amount_minor is None
            or (amount_minor is not None and amount_minor > policy.max_amount_minor)
        )
    )


@app.get("/api/policies")
def list_policies(org: str = Depends(tenant), db: Session = Depends(db_session)):
    set_organization_context(db, org)
    return [
        policy_view(policy)
        for policy in db.scalars(
            select(Policy)
            .where(Policy.organization_id == org)
            .order_by(Policy.created_at.desc())
        ).all()
    ]


@app.post("/api/policies", status_code=201)
def create_policy(
    body: PolicyIn,
    org: str = Depends(tenant),
    db: Session = Depends(db_session),
    principal: Principal = Depends(
        require_roles("Owner", "Administrator", "Security Analyst")
    ),
):
    if body.action not in POLICY_ACTIONS:
        raise HTTPException(422, "Policy action is not supported")
    set_organization_context(db, org)
    policy = Policy(
        organization_id=org,
        created_by_user_id=principal.user_id,
        name=body.name,
        description=body.description,
        action=body.action,
        resource_prefix=body.resource_prefix,
        max_amount_minor=body.max_amount_minor,
        enabled=False,
    )
    db.add(policy)
    audit(
        db,
        org,
        "policy.created",
        {"policy_id": policy.id, "name": policy.name, "enabled": False},
    )
    db.commit()
    return policy_view(policy)


@app.get("/api/policies/{policy_id}")
def get_policy(
    policy_id: str,
    org: str = Depends(tenant),
    db: Session = Depends(db_session),
):
    set_organization_context(db, org)
    policy = db.scalar(
        select(Policy).where(Policy.id == policy_id, Policy.organization_id == org)
    )
    if not policy:
        raise HTTPException(404, "Policy not found")
    return policy_view(policy)


@app.patch("/api/policies/{policy_id}")
def update_policy(
    policy_id: str,
    body: PolicyUpdate,
    org: str = Depends(tenant),
    db: Session = Depends(db_session),
    principal: Principal = Depends(
        require_roles("Owner", "Administrator", "Security Analyst")
    ),
):
    set_organization_context(db, org)
    policy = db.scalar(
        select(Policy)
        .where(Policy.id == policy_id, Policy.organization_id == org)
        .with_for_update()
    )
    if not policy:
        raise HTTPException(404, "Policy not found")
    changes = body.model_dump(exclude_unset=True)
    if "action" in changes and changes["action"] not in POLICY_ACTIONS:
        raise HTTPException(422, "Policy action is not supported")
    if policy.enabled and any(
        key in changes for key in ("action", "resource_prefix", "max_amount_minor")
    ):
        raise HTTPException(
            409, "Deactivate a policy before changing its enforcement rule"
        )
    for key, value in changes.items():
        setattr(policy, key, value)
    policy.updated_at = datetime.now(UTC)
    audit(
        db,
        org,
        "policy.updated",
        {
            "policy_id": policy.id,
            "changed_fields": sorted(changes),
            "actor_user_id": principal.user_id,
        },
    )
    db.commit()
    return policy_view(policy)


@app.post("/api/policies/{policy_id}/test")
def test_policy(
    policy_id: str,
    body: PolicyTestIn,
    org: str = Depends(tenant),
    db: Session = Depends(db_session),
):
    set_organization_context(db, org)
    policy = db.scalar(
        select(Policy).where(Policy.id == policy_id, Policy.organization_id == org)
    )
    if not policy:
        raise HTTPException(404, "Policy not found")
    baseline = evaluate_policy_engine(
        "active", body.action, body.resource, None, body.amount_minor
    )
    decision = evaluate_organization_policies(
        db, org, baseline, body.action, body.resource, body.amount_minor
    )
    return {
        **decision,
        "tested_policy_id": policy.id,
        "tested_policy_matches": policy.enabled
        and policy_matches(policy, body.action, body.resource, body.amount_minor),
        "simulated": True,
    }


@app.get("/api/approvals")
def list_approvals(org: str = Depends(tenant), db: Session = Depends(db_session)):
    set_organization_context(db, org)
    approvals = db.scalars(
        select(Approval)
        .where(Approval.organization_id == org)
        .order_by(Approval.created_at.desc())
        .limit(200)
    ).all()
    now = datetime.now(UTC)
    changed = False
    for approval in approvals:
        expires_at = (
            approval.expires_at.replace(tzinfo=UTC)
            if approval.expires_at and approval.expires_at.tzinfo is None
            else approval.expires_at
        )
        if approval.status == "pending" and expires_at and expires_at <= now:
            approval.status = "expired"
            audit(
                db,
                org,
                "approval.expired",
                {"approval_id": approval.id, "agent_id": approval.agent_id},
            )
            changed = True
    if changed:
        db.commit()
    return [
        {
            "id": a.id,
            "agent_id": a.agent_id,
            "action": a.action,
            "resource": a.resource,
            "amount_minor": a.amount_minor,
            "reason": a.reason,
            "status": a.status,
            "created_at": a.created_at.isoformat(),
            "expires_at": a.expires_at.isoformat() if a.expires_at else None,
        }
        for a in approvals
    ]


def notification_view(item: Notification) -> dict[str, Any]:
    return {
        "id": item.id,
        "event_id": item.event_id,
        "event_type": item.event_type,
        "title": item.title,
        "summary": item.summary,
        "severity": item.severity,
        "created_at": item.created_at.isoformat(),
        "read_at": item.read_at.isoformat() if item.read_at else None,
    }


@app.get("/api/notifications")
def list_notifications(
    org: str = Depends(tenant),
    principal: Principal = Depends(current_principal),
    db: Session = Depends(db_session),
):
    set_organization_context(db, org)
    items = db.scalars(
        select(Notification)
        .where(
            Notification.organization_id == org,
            Notification.user_id == principal.user_id,
        )
        .order_by(Notification.created_at.desc(), Notification.id.desc())
        .limit(50)
    ).all()
    unread = (
        db.scalar(
            select(func.count())
            .select_from(Notification)
            .where(
                Notification.organization_id == org,
                Notification.user_id == principal.user_id,
                Notification.read_at.is_(None),
            )
        )
        or 0
    )
    return {
        "items": [notification_view(item) for item in items],
        "unread_count": unread,
    }


@app.post("/api/notifications/{notification_id}/read")
def mark_notification_read(
    notification_id: str,
    org: str = Depends(tenant),
    principal: Principal = Depends(current_principal),
    db: Session = Depends(db_session),
):
    set_organization_context(db, org)
    item = db.scalar(
        select(Notification).where(
            Notification.id == notification_id,
            Notification.organization_id == org,
            Notification.user_id == principal.user_id,
        )
    )
    if not item:
        raise HTTPException(404, "Notification not found")
    if item.read_at is None:
        item.read_at = datetime.now(UTC)
        db.commit()
    return notification_view(item)


@app.websocket("/api/notifications/stream")
async def notification_stream(websocket: WebSocket):
    origin = websocket.headers.get("origin")
    if origin and origin not in FRONTEND_ORIGINS:
        await websocket.close(code=4403)
        return
    raw_session = websocket.cookies.get("nexus_session")
    if not raw_session:
        await websocket.close(code=4401)
        return
    await websocket.accept()
    sent_ids: set[str] = set()
    deadline = time.monotonic() + 600
    try:
        while time.monotonic() < deadline:
            with SessionLocal() as db:
                session = db.scalar(
                    select(AuthSession).where(
                        AuthSession.token_hash == _hash_secret(raw_session),
                        AuthSession.revoked.is_(False),
                    )
                )
                now = datetime.now(UTC)
                expires_at = (
                    session.expires_at.replace(tzinfo=UTC)
                    if session and session.expires_at.tzinfo is None
                    else session.expires_at
                    if session
                    else now
                )
                membership = (
                    db.scalar(
                        select(Membership).where(
                            Membership.user_id == session.user_id,
                            Membership.organization_id == session.organization_id,
                        )
                    )
                    if session and expires_at > now
                    else None
                )
                if not session or expires_at <= now or not membership:
                    await websocket.close(code=4401)
                    return
                set_organization_context(db, session.organization_id)
                items = db.scalars(
                    select(Notification)
                    .where(
                        Notification.organization_id == session.organization_id,
                        Notification.user_id == session.user_id,
                    )
                    .order_by(Notification.created_at.desc(), Notification.id.desc())
                    .limit(50)
                ).all()
                pending = [item for item in reversed(items) if item.id not in sent_ids]
                for item in pending:
                    await websocket.send_json(notification_view(item))
                    sent_ids.add(item.id)
                if len(sent_ids) > 1000:
                    sent_ids = set(list(sent_ids)[-500:])
            await asyncio.sleep(2)
    except WebSocketDisconnect:
        return
    except Exception:
        logger.exception("Notification stream terminated unexpectedly")
        try:
            await websocket.close(code=1011)
        except RuntimeError:
            pass
        return


@app.post("/api/approvals", status_code=201)
def create_approval(
    body: ApprovalIn,
    org: str = Depends(tenant),
    db: Session = Depends(db_session),
    principal: Principal = Depends(
        require_roles("Owner", "Administrator", "Developer")
    ),
):
    agent = get_agent(db, org, body.agent_id)
    if agent.status != "active":
        raise HTTPException(403, "Inactive agents cannot request approval")
    item = Approval(
        id=str(uuid.uuid4()),
        organization_id=org,
        agent_id=agent.id,
        requested_by_user_id=principal.user_id,
        action=body.action,
        resource=body.resource,
        amount_minor=body.amount_minor,
        reason=body.reason,
        expires_at=datetime.now(UTC) + timedelta(minutes=30),
    )
    db.add(item)
    audit(
        db,
        org,
        "approval.requested",
        {
            "approval_id": item.id,
            "agent_id": agent.id,
            "action": body.action,
            "resource": body.resource,
            "amount_minor": body.amount_minor,
            "actor_user_id": principal.user_id,
        },
    )
    db.commit()
    return {"id": item.id, "status": item.status}


@app.post("/api/approvals/{approval_id}/decision")
def decide_approval(
    approval_id: str,
    body: ApprovalDecision,
    org: str = Depends(tenant),
    db: Session = Depends(db_session),
    principal: Principal = Depends(
        require_roles("Owner", "Administrator", "Security Analyst")
    ),
):
    item = db.scalar(
        select(Approval).where(
            Approval.id == approval_id, Approval.organization_id == org
        )
    )
    if not item:
        raise HTTPException(404, "Approval not found")
    now = datetime.now(UTC)
    expires_at = (
        item.expires_at.replace(tzinfo=UTC)
        if item.expires_at and item.expires_at.tzinfo is None
        else item.expires_at
    )
    if item.status == "pending" and expires_at and expires_at <= now:
        item.status = "expired"
        audit(
            db,
            org,
            "approval.expired",
            {"approval_id": item.id, "agent_id": item.agent_id},
        )
        db.commit()
        raise HTTPException(409, "Approval has expired")
    if item.status != "pending":
        raise HTTPException(409, "Approval is no longer pending")
    if item.requested_by_user_id == principal.user_id:
        raise HTTPException(403, "You cannot approve your own request")
    item.status = body.decision
    audit(
        db,
        org,
        "approval.decided",
        {
            "approval_id": item.id,
            "decision": body.decision,
            "actor_user_id": principal.user_id,
        },
    )
    db.commit()
    return {"id": item.id, "status": item.status}


@app.get("/api/wallets")
def wallets(org: str = Depends(tenant), db: Session = Depends(db_session)):
    return [
        {"id": w.id, "name": w.name, "balance_minor": w.balance_minor}
        for w in db.scalars(select(Wallet).where(Wallet.organization_id == org)).all()
    ]


@app.get("/api/transactions")
def transactions(org: str = Depends(tenant), db: Session = Depends(db_session)):
    rows = db.execute(
        select(LedgerEntry, Wallet)
        .join(Wallet, Wallet.id == LedgerEntry.wallet_id)
        .where(LedgerEntry.organization_id == org, Wallet.organization_id == org)
        .order_by(LedgerEntry.created_at.desc())
        .limit(250)
    ).all()
    return [
        {
            "id": entry.id,
            "wallet_id": wallet.id,
            "wallet_name": wallet.name,
            "agent_id": entry.agent_id,
            "amount_minor": entry.amount_minor,
            "created_at": entry.created_at.isoformat(),
        }
        for entry, wallet in rows
    ]


@app.get("/api/security/checks")
def security_checks(principal: Principal = Depends(current_principal)):
    class MatchingApproval:
        status = "approved"
        action = "transfer"
        resource = "wallet:security-check"
        amount_minor = 1

    checks = [
        ("revoked_agent_denied", "revoked", "read", "agent:self", None, None, "DENY"),
        (
            "unknown_action_denied",
            "active",
            "run_shell",
            "host:local",
            None,
            None,
            "DENY",
        ),
        (
            "sensitive_action_requires_approval",
            "active",
            "transfer",
            "wallet:security-check",
            None,
            1,
            "REQUIRE_APPROVAL",
        ),
        (
            "mismatched_approval_rejected",
            "active",
            "transfer",
            "wallet:other",
            MatchingApproval(),
            1,
            "REQUIRE_APPROVAL",
        ),
    ]
    results = []
    for name, status, action, resource, approval, amount, expected in checks:
        actual = evaluate_policy_engine(status, action, resource, approval, amount)
        results.append(
            {
                "name": name,
                "expected": expected,
                **actual,
                "passed": actual["decision"] == expected,
            }
        )
    return {
        "organization_id": principal.organization_id,
        "passed": all(item["passed"] for item in results),
        "checks": results,
    }


def _task_view(task: Task) -> dict[str, Any]:
    return {
        "id": task.id,
        "title": task.title,
        "instructions": task.instructions,
        "assigned_agent_id": task.assigned_agent_id,
        "status": task.status,
        "created_at": task.created_at.isoformat(),
        "updated_at": task.updated_at.isoformat(),
    }


def _execution_view(execution: Execution) -> dict[str, Any]:
    return {
        "id": execution.id,
        "task_id": execution.task_id,
        "status": execution.status,
        "started_at": execution.started_at.isoformat()
        if execution.started_at
        else None,
        "finished_at": execution.finished_at.isoformat()
        if execution.finished_at
        else None,
        "exit_code": execution.exit_code,
        "stdout": execution.stdout[:65536],
        "stderr": execution.stderr[:65536],
        "logs_truncated": len(execution.stdout) > 65536
        or len(execution.stderr) > 65536,
        "created_at": execution.created_at.isoformat(),
    }


@app.get("/api/tasks")
def list_tasks(org: str = Depends(tenant), db: Session = Depends(db_session)):
    tasks = db.scalars(
        select(Task)
        .where(Task.organization_id == org)
        .order_by(Task.created_at.desc())
        .limit(200)
    ).all()
    return [_task_view(task) for task in tasks]


@app.post("/api/tasks", status_code=202)
def create_task(
    body: TaskIn,
    org: str = Depends(tenant),
    db: Session = Depends(db_session),
    principal: Principal = Depends(
        require_roles("Owner", "Administrator", "Developer")
    ),
):
    if body.assigned_agent_id:
        agent = get_agent(db, org, body.assigned_agent_id)
        if agent.status != "active":
            raise HTTPException(409, "Tasks can only target active agents")
    task = Task(
        id=str(uuid.uuid4()),
        organization_id=org,
        created_by_user_id=principal.user_id,
        assigned_agent_id=body.assigned_agent_id,
        title=body.title.strip(),
        instructions=body.instructions.strip(),
        status="queued",
    )
    if not task.title or not task.instructions:
        raise HTTPException(422, "Task title and instructions cannot be blank")
    db.add(task)
    audit(
        db,
        org,
        "task.queued",
        {
            "task_id": task.id,
            "assigned_agent_id": task.assigned_agent_id,
            "actor_user_id": principal.user_id,
        },
    )
    db.commit()
    db.refresh(task)
    return {
        **_task_view(task),
        "execution_enabled": False,
        "worker_status": "unavailable",
    }


@app.get("/api/tasks/{task_id}")
def get_task(
    task_id: str, org: str = Depends(tenant), db: Session = Depends(db_session)
):
    task = db.scalar(
        select(Task).where(Task.id == task_id, Task.organization_id == org)
    )
    if not task:
        raise HTTPException(404, "Task not found")
    return _task_view(task)


@app.get("/api/tasks/{task_id}/timeline")
def task_timeline(
    task_id: str,
    org: str = Depends(tenant),
    db: Session = Depends(db_session),
):
    task = db.scalar(
        select(Task).where(Task.id == task_id, Task.organization_id == org)
    )
    if not task:
        raise HTTPException(404, "Task not found")
    events = db.scalars(
        select(AuditEvent)
        .where(
            AuditEvent.organization_id == org,
            AuditEvent.payload.contains(task_id),
        )
        .order_by(AuditEvent.created_at.desc())
        .limit(500)
    ).all()
    task_events = []
    for item in events:
        try:
            payload = json.loads(item.payload)
        except (TypeError, json.JSONDecodeError):
            continue
        if payload.get("task_id") == task_id:
            task_events.append(
                {
                    "id": item.id,
                    "event_type": item.event_type,
                    "payload": payload,
                    "created_at": item.created_at.isoformat(),
                    "event_hash": item.event_hash,
                }
            )
    executions = db.scalars(
        select(Execution)
        .where(
            Execution.organization_id == org,
            Execution.task_id == task_id,
        )
        .order_by(Execution.created_at)
    ).all()
    return {
        "task": _task_view(task),
        "events": list(reversed(task_events)),
        "executions": [_execution_view(item) for item in executions],
        "execution_enabled": False,
    }


@app.post("/api/tasks/{task_id}/cancel")
def cancel_task(
    task_id: str,
    org: str = Depends(tenant),
    db: Session = Depends(db_session),
    principal: Principal = Depends(
        require_roles("Owner", "Administrator", "Developer")
    ),
):
    task = db.scalar(
        select(Task).where(Task.id == task_id, Task.organization_id == org)
    )
    if not task:
        raise HTTPException(404, "Task not found")
    if (
        principal.role not in {"Owner", "Administrator"}
        and task.created_by_user_id != principal.user_id
    ):
        raise HTTPException(
            403,
            "Only the task creator or an organization administrator can cancel this task",
        )
    if task.status != "queued":
        raise HTTPException(409, "Only queued tasks can be cancelled")
    task.status = "cancelled"
    task.updated_at = datetime.now(UTC)
    audit(
        db,
        org,
        "task.cancelled",
        {"task_id": task.id, "actor_user_id": principal.user_id},
    )
    db.commit()
    db.refresh(task)
    return _task_view(task)


@app.get("/api/executions")
def list_executions(org: str = Depends(tenant), db: Session = Depends(db_session)):
    executions = db.scalars(
        select(Execution)
        .where(Execution.organization_id == org)
        .order_by(Execution.created_at.desc())
        .limit(200)
    ).all()
    return [_execution_view(execution) for execution in executions]


@app.get("/api/executions/{execution_id}")
def get_execution(
    execution_id: str, org: str = Depends(tenant), db: Session = Depends(db_session)
):
    execution = db.scalar(
        select(Execution).where(
            Execution.id == execution_id, Execution.organization_id == org
        )
    )
    if not execution:
        raise HTTPException(404, "Execution not found")
    return _execution_view(execution)


@app.post("/api/wallets", status_code=201)
def create_wallet(
    body: WalletIn,
    org: str = Depends(tenant),
    db: Session = Depends(db_session),
    principal: Principal = Depends(require_roles("Owner", "Administrator")),
):
    wallet = Wallet(
        id=str(uuid.uuid4()),
        organization_id=org,
        name=body.name,
        balance_minor=body.opening_balance_minor,
    )
    db.add(wallet)
    audit(
        db,
        org,
        "wallet.created",
        {
            "wallet_id": wallet.id,
            "opening_balance_minor": body.opening_balance_minor,
            "actor_user_id": principal.user_id,
        },
    )
    db.commit()
    return {"id": wallet.id, "name": wallet.name, "balance_minor": wallet.balance_minor}


@app.post("/api/wallets/{wallet_id}/transfers")
def transfer(
    wallet_id: str,
    body: TransferIn,
    org: str = Depends(tenant),
    db: Session = Depends(db_session),
    principal: Principal = Depends(
        require_roles("Owner", "Administrator", "Developer")
    ),
):
    agent = db.scalar(
        select(Agent)
        .where(Agent.id == body.agent_id, Agent.organization_id == org)
        .with_for_update()
    )
    if not agent:
        raise HTTPException(404, "Agent not found")
    resource = f"wallet:{wallet_id}"
    verify_agent_request(
        db,
        org,
        agent,
        "transfer",
        resource,
        body.amount_minor,
        body.approval_id,
        body.capability_id,
        body.idempotency_key,
        body.nonce,
        body.timestamp,
        body.signature,
    )
    authorized_capability(
        db, org, body.capability_id, agent.id, "transfer", resource, body.amount_minor
    )
    approval = _approved_transfer(
        db, org, agent.id, wallet_id, body.amount_minor, body.approval_id
    )
    if not approval:
        raise HTTPException(
            403, "A matching approval for this amount and an active agent is required"
        )
    return _execute_transfer(
        db,
        org,
        agent,
        wallet_id,
        body.amount_minor,
        approval,
        body.idempotency_key,
        principal.user_id,
    )


@app.get("/api/agents/{agent_id}/memory")
def list_memory(
    agent_id: str, org: str = Depends(tenant), db: Session = Depends(db_session)
):
    get_agent(db, org, agent_id)
    return [
        {"id": m.id, "content": m.content, "created_at": m.created_at.isoformat()}
        for m in db.scalars(
            select(Memory).where(
                Memory.organization_id == org, Memory.owner_agent_id == agent_id
            )
        ).all()
    ]


@app.post("/api/agents/{agent_id}/memory", status_code=201)
def add_memory(
    agent_id: str,
    body: MemoryIn,
    org: str = Depends(tenant),
    db: Session = Depends(db_session),
    principal: Principal = Depends(
        require_roles("Owner", "Administrator", "Developer")
    ),
):
    get_agent(db, org, agent_id)
    item = Memory(
        id=str(uuid.uuid4()),
        organization_id=org,
        owner_agent_id=agent_id,
        content=body.content,
    )
    db.add(item)
    audit(
        db,
        org,
        "memory.created",
        {
            "memory_id": item.id,
            "owner_agent_id": agent_id,
            "actor_user_id": principal.user_id,
        },
    )
    db.commit()
    return {"id": item.id, "owner_agent_id": agent_id}


@app.get("/api/audit")
def list_audit(org: str = Depends(tenant), db: Session = Depends(db_session)):
    events = db.scalars(
        select(AuditEvent)
        .where(AuditEvent.organization_id == org)
        .order_by(AuditEvent.created_at.desc())
        .limit(100)
    ).all()
    return [
        {
            "id": e.id,
            "event_type": e.event_type,
            "payload": json.loads(e.payload),
            "previous_hash": e.previous_hash,
            "event_hash": e.event_hash,
            "created_at": e.created_at.isoformat(),
        }
        for e in events
    ]


@app.get("/api/audit/verify")
def verify_audit(org: str = Depends(tenant), db: Session = Depends(db_session)):
    events = db.scalars(
        select(AuditEvent)
        .where(AuditEvent.organization_id == org)
        .order_by(AuditEvent.created_at.asc())
    ).all()
    previous = "0" * 64
    for audit_event in events:
        payload = json.loads(audit_event.payload)
        canonical = json.dumps(
            {
                "organization_id": org,
                "event_type": audit_event.event_type,
                "payload": payload,
                "previous_hash": previous,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        if (
            audit_event.previous_hash != previous
            or audit_event.event_hash != hashlib.sha256(canonical.encode()).hexdigest()
        ):
            return {"valid": False, "event_id": audit_event.id}
        previous = audit_event.event_hash
    return {"valid": True, "verified_events": len(events)}


@app.get("/api/audit/{event_id}")
def get_audit_event(
    event_id: str, org: str = Depends(tenant), db: Session = Depends(db_session)
):
    event = db.scalar(
        select(AuditEvent).where(
            AuditEvent.id == event_id, AuditEvent.organization_id == org
        )
    )
    if not event:
        raise HTTPException(404, "Audit event not found")
    return {
        "id": event.id,
        "event_type": event.event_type,
        "payload": json.loads(event.payload),
        "previous_hash": event.previous_hash,
        "event_hash": event.event_hash,
        "created_at": event.created_at.isoformat(),
    }

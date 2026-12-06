import asyncio
from datetime import UTC, datetime, timedelta
from http.cookies import SimpleCookie
from types import SimpleNamespace

import pytest
from fastapi import HTTPException, Response
from sqlalchemy import select

from app.main import (
    AuthSession,
    Base,
    LoginIn,
    MemberRoleIn,
    Membership,
    Organization,
    PasswordResetConfirmIn,
    PasswordResetRequestIn,
    Principal,
    RegisterIn,
    SessionLocal,
    User,
    _hash_secret,
    confirm_password_reset,
    csrf_guard,
    current_principal,
    engine,
    login,
    register,
    request_password_reset,
    require_roles,
    tenant,
    update_member,
)


@pytest.fixture(autouse=True)
def clean_database():
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    yield
    Base.metadata.drop_all(engine)


def test_registration_creates_owner_and_opaque_csrf_protected_session():
    response = Response()
    with SessionLocal() as db:
        result = register(
            RegisterIn(
                email="  Owner@Example.com ",
                password="correct horse battery",
                organization_name="Example org",
            ),
            response,
            db,
        )
        user = db.get(User, result["user_id"])
        assert user.email == "owner@example.com"
        assert user.password_hash != "correct horse battery"
        assert user.password_hash.startswith("$argon2id$")
        membership = db.scalar(select(Membership).where(Membership.user_id == user.id))
        assert membership.role == "Owner"
        assert "httponly" in response.headers.get("set-cookie", "").lower()
        cookie = SimpleCookie()
        for header in response.headers.getlist("set-cookie"):
            cookie.load(header)
        raw_session = cookie["nexus_session"].value
        csrf = cookie["nexus_csrf"].value
        stored = db.scalar(select(AuthSession).where(AuthSession.user_id == user.id))
        assert stored.token_hash == _hash_secret(raw_session)
        assert stored.csrf_hash == _hash_secret(csrf)

        with pytest.raises(HTTPException) as wrong_password:
            login(
                LoginIn(email="owner@example.com", password="incorrect"), Response(), db
            )
        assert wrong_password.value.status_code == 401
        logged_in = login(
            LoginIn(email="owner@example.com", password="correct horse battery"),
            Response(),
            db,
        )
        assert logged_in["user_id"] == user.id

        valid_request = SimpleNamespace(
            cookies={"nexus_session": raw_session, "nexus_csrf": csrf},
            method="POST",
            headers={"x-csrf-token": csrf},
        )
        principal = current_principal(valid_request, db)
        assert tenant(principal) == result["organization_id"]
        assert principal.role == "Owner"
        assert require_roles("Owner")(principal) == principal

        invalid_request = SimpleNamespace(
            cookies={"nexus_session": raw_session, "nexus_csrf": csrf},
            method="POST",
            headers={"x-csrf-token": "wrong"},
        )
        with pytest.raises(HTTPException) as denied:
            current_principal(invalid_request, db)
        assert denied.value.status_code == 403


def test_http_security_headers_are_set_on_api_responses():
    request = SimpleNamespace(method="GET", url=SimpleNamespace(path="/health"))

    async def next_response(_request):
        return Response("ok")

    response = asyncio.run(csrf_guard(request, next_response))
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert "camera=()" in response.headers["permissions-policy"]


def test_membership_is_required_for_tenant_resolution_and_roles_are_enforced():
    with SessionLocal() as db:
        org_a = Organization(id="org-a", name="A")
        org_b = Organization(id="org-b", name="B")
        user = User(id="user-a", email="a@example.com", password_hash="not-used")
        db.add_all([org_a, org_b, user])
        db.flush()
        db.add(
            Membership(
                id="member-a", user_id=user.id, organization_id=org_a.id, role="Viewer"
            )
        )
        session = AuthSession(
            id="session-a",
            user_id=user.id,
            organization_id=org_a.id,
            token_hash=_hash_secret("raw-session"),
            csrf_hash=_hash_secret("csrf-value"),
            expires_at=datetime.now(UTC) + timedelta(hours=1),
        )
        db.add(session)
        db.commit()
        request = SimpleNamespace(
            cookies={"nexus_session": "raw-session"}, method="GET", headers={}
        )
        principal = current_principal(request, db)
        assert tenant(principal) == "org-a"
        with pytest.raises(HTTPException) as denied:
            require_roles("Owner", "Administrator")(principal)
        assert denied.value.status_code == 403

        membership = db.scalar(select(Membership).where(Membership.user_id == user.id))
        db.delete(membership)
        db.commit()
        with pytest.raises(HTTPException) as no_membership:
            current_principal(request, db)
        assert no_membership.value.status_code == 401


def test_administrator_cannot_change_owner_membership():
    with SessionLocal() as db:
        organization = Organization(id="org-roles", name="Roles")
        owner = User(
            id="owner-user", email="owner@roles.test", password_hash="not-used"
        )
        administrator = User(
            id="admin-user", email="admin@roles.test", password_hash="not-used"
        )
        db.add_all([organization, owner, administrator])
        db.flush()
        owner_membership = Membership(
            id="owner-member",
            user_id=owner.id,
            organization_id=organization.id,
            role="Owner",
        )
        admin_membership = Membership(
            id="admin-member",
            user_id=administrator.id,
            organization_id=organization.id,
            role="Administrator",
        )
        db.add_all([owner_membership, admin_membership])
        db.commit()
        admin = Principal(
            administrator.id,
            organization.id,
            administrator.email,
            "Administrator",
            "admin-session",
        )
        with pytest.raises(HTTPException) as denied:
            update_member(owner_membership.id, MemberRoleIn(role="Viewer"), admin, db)
        assert denied.value.status_code == 403


def test_login_rate_limit_returns_429_after_ten_attempts(monkeypatch):
    from app import main

    monkeypatch.setattr(main, "redis_client", None)
    monkeypatch.setattr(main.password_hash, "verify", lambda password, hashed: False)
    with SessionLocal() as db:
        for _ in range(10):
            with pytest.raises(HTTPException) as denied:
                login(
                    LoginIn(
                        email="rate-limit@example.com", password="not-the-password"
                    ),
                    Response(),
                    db,
                )
            assert denied.value.status_code == 401
        with pytest.raises(HTTPException) as limited:
            login(
                LoginIn(email="rate-limit@example.com", password="not-the-password"),
                Response(),
                db,
            )
        assert limited.value.status_code == 429
        assert limited.value.headers["Retry-After"] == "900"


def test_password_reset_is_one_time_revokes_sessions_and_does_not_enumerate(
    monkeypatch,
):
    from app import main

    monkeypatch.setattr(main, "SMTP_HOST", "mail.test")
    sent = []
    monkeypatch.setattr(
        main,
        "send_password_reset_email",
        lambda email, token: sent.append((email, token)),
    )
    response = Response()
    with SessionLocal() as db:
        created = register(
            RegisterIn(
                email="recover@example.com",
                password="initial password 123",
                organization_name="Recovery org",
            ),
            response,
            db,
        )
        cookie = SimpleCookie()
        for header in response.headers.getlist("set-cookie"):
            cookie.load(header)
        raw_session = cookie["nexus_session"].value
        request = SimpleNamespace(
            cookies={"nexus_session": raw_session}, method="GET", headers={}
        )
        assert current_principal(request, db).user_id == created["user_id"]
        generic = request_password_reset(
            PasswordResetRequestIn(email="missing@example.com"), db
        )
        requested = request_password_reset(
            PasswordResetRequestIn(email="recover@example.com"), db
        )
        assert requested == generic
        assert sent and sent[0][0] == "recover@example.com"
        result = confirm_password_reset(
            PasswordResetConfirmIn(
                token=sent[0][1], password="replacement password 456"
            ),
            db,
        )
        assert result["ok"] is True
        with pytest.raises(HTTPException) as reused:
            confirm_password_reset(
                PasswordResetConfirmIn(
                    token=sent[0][1], password="another password 789"
                ),
                db,
            )
        assert reused.value.status_code == 400
        with pytest.raises(HTTPException) as revoked_session:
            current_principal(request, db)
        assert revoked_session.value.status_code == 401
        with pytest.raises(HTTPException) as old_password:
            login(
                LoginIn(email="recover@example.com", password="initial password 123"),
                Response(),
                db,
            )
        assert old_password.value.status_code == 401
        logged_in = login(
            LoginIn(email="recover@example.com", password="replacement password 456"),
            Response(),
            db,
        )
        assert logged_in["user_id"] == created["user_id"]

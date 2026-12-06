import asyncio
import base64
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.hazmat.primitives import serialization
from fastapi import HTTPException
from fastapi.testclient import TestClient
from mcp import Client
from sqlalchemy import select

from app.main import (
    AgentActionIn,
    AgentIn,
    Approval,
    ApprovalDecision,
    ApprovalIn,
    AuditEvent,
    Base,
    Capability,
    CapabilityIn,
    DecisionIn,
    Membership,
    MemoryIn,
    Notification,
    Organization,
    OrganizationUpdate,
    PolicyIn,
    PolicyUpdate,
    Principal,
    SessionLocal,
    TaskIn,
    TransferIn,
    User,
    Wallet,
    WalletIn,
    _approved_transfer,
    _verify_signature,
    add_memory,
    agent_request_payload,
    app,
    cancel_task,
    capability_payload,
    consume_agent_nonce,
    create_agent,
    create_approval,
    create_capability,
    create_policy,
    create_task,
    create_wallet,
    decide_approval,
    engine,
    evaluate,
    gateway_execute,
    get_agent,
    get_audit_event,
    get_policy,
    get_task,
    list_approvals,
    list_memory,
    list_tasks,
    policy_decision,
    revoke_agent,
    revoke_capability,
    rotate_agent_credentials,
    task_timeline,
    transfer,
    update_organization,
    update_policy,
    verify_audit,
)
from app.mcp_gateway import server as mcp_server


def actor(org: str, role="Owner", user_id="user-test"):
    return Principal(user_id, org, f"{user_id}@example.com", role, "session-test")


def signed_transfer(
    agent: dict,
    org: str,
    wallet_id: str,
    capability_id: str,
    amount: int,
    approval_id: str,
    request_id: str,
    nonce: str | None = None,
) -> TransferIn:
    nonce = nonce or uuid.uuid4().hex
    timestamp = int(datetime.now(UTC).timestamp())
    private = serialization.load_pem_private_key(
        agent["private_key_once"].encode(), password=None
    )
    payload = agent_request_payload(
        org,
        agent["id"],
        "transfer",
        f"wallet:{wallet_id}",
        amount,
        approval_id,
        capability_id,
        request_id,
        nonce,
        timestamp,
    )
    signature = base64.urlsafe_b64encode(private.sign(payload)).decode().rstrip("=")
    return TransferIn(
        amount_minor=amount,
        idempotency_key=request_id,
        agent_id=agent["id"],
        approval_id=approval_id,
        capability_id=capability_id,
        nonce=nonce,
        timestamp=timestamp,
        signature=signature,
    )


def root_capability(agent_id: str, wallet_id: str, org: str, db) -> str:
    result = create_capability(
        CapabilityIn(
            subject_agent_id=agent_id,
            actions=["transfer"],
            resources=[f"wallet:{wallet_id}"],
            amount_limit_minor=300,
            expires_at=datetime.now(UTC) + timedelta(hours=1),
        ),
        actor(org),
        db,
    )
    return result["id"]


@pytest.fixture(autouse=True)
def clean_database():
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    yield
    Base.metadata.drop_all(engine)


def test_mcp_gateway_tool_is_registered_and_uses_signed_gateway():
    async def exercise_tool():
        org = "mcp-org"
        with SessionLocal() as db:
            agent = create_agent(
                AgentIn(name="mcp-agent"), org, db, actor(org, "Developer")
            )
            capability = create_capability(
                CapabilityIn(
                    subject_agent_id=agent["id"],
                    actions=["read"],
                    resources=[f"agent:{agent['id']}"],
                    expires_at=datetime.now(UTC) + timedelta(hours=1),
                ),
                actor(org),
                db,
            )
        request_id = "mcp-request-0001"
        nonce = uuid.uuid4().hex
        timestamp = int(datetime.now(UTC).timestamp())
        private = serialization.load_pem_private_key(
            agent["private_key_once"].encode(), password=None
        )
        payload = agent_request_payload(
            org,
            agent["id"],
            "read",
            f"agent:{agent['id']}",
            None,
            None,
            capability["id"],
            request_id,
            nonce,
            timestamp,
        )
        signature = base64.urlsafe_b64encode(private.sign(payload)).decode().rstrip("=")
        async with Client(mcp_server) as client:
            tools = await client.list_tools()
            assert [tool.name for tool in tools.tools] == ["nexus_gateway_execute"]
            denied = await client.call_tool(
                "nexus_gateway_execute",
                {
                    "organization_id": org,
                    "agent_id": "missing-agent",
                    "capability_id": capability["id"],
                    "action": "read",
                    "resource": f"agent:{agent['id']}",
                    "request_id": "mcp-request-denied",
                    "nonce": uuid.uuid4().hex,
                    "timestamp": timestamp,
                    "signature": signature,
                },
            )
            assert denied.is_error
            result = await client.call_tool(
                "nexus_gateway_execute",
                {
                    "organization_id": org,
                    "agent_id": agent["id"],
                    "capability_id": capability["id"],
                    "action": "read",
                    "resource": f"agent:{agent['id']}",
                    "request_id": request_id,
                    "nonce": nonce,
                    "timestamp": timestamp,
                    "signature": signature,
                },
            )
            assert not result.is_error
            assert result.structured_content["result"]["id"] == agent["id"]

    asyncio.run(exercise_tool())


def test_organization_policy_deny_is_enforced_by_gateway_and_scoped():
    org = "policy-org"
    with SessionLocal() as db:
        agent = create_agent(AgentIn(name="policy-agent"), org, db, actor(org))
        capability = create_capability(
            CapabilityIn(
                subject_agent_id=agent["id"],
                actions=["read"],
                resources=[f"agent:{agent['id']}"],
                expires_at=datetime.now(UTC) + timedelta(hours=1),
            ),
            actor(org),
            db,
        )
        draft = create_policy(
            PolicyIn(
                name="Block this agent read",
                action="read",
                resource_prefix=f"agent:{agent['id']}",
            ),
            org,
            db,
            actor(org),
        )
        assert draft["enabled"] is False
        with pytest.raises(HTTPException) as other_tenant:
            get_policy(draft["id"], "other-org", db)
        assert other_tenant.value.status_code == 404

        update_policy(draft["id"], PolicyUpdate(enabled=True), org, db, actor(org))
        timestamp = int(datetime.now(UTC).timestamp())
        nonce = uuid.uuid4().hex
        request_id = "policy-gateway-deny-01"
        private = serialization.load_pem_private_key(
            agent["private_key_once"].encode(), password=None
        )
        payload = agent_request_payload(
            org,
            agent["id"],
            "read",
            f"agent:{agent['id']}",
            None,
            None,
            capability["id"],
            request_id,
            nonce,
            timestamp,
        )
        action = AgentActionIn(
            organization_id=org,
            agent_id=agent["id"],
            capability_id=capability["id"],
            action="read",
            resource=f"agent:{agent['id']}",
            request_id=request_id,
            nonce=nonce,
            timestamp=timestamp,
            signature=base64.urlsafe_b64encode(private.sign(payload))
            .decode()
            .rstrip("="),
        )
        denied = gateway_execute(action, db)
        assert denied["decision"] == "DENY"
        assert denied["reason_code"] == "POLICY_DENY"
        assert denied["policy_id"] == draft["id"]

        update_policy(draft["id"], PolicyUpdate(enabled=False), org, db, actor(org))
        next_nonce = uuid.uuid4().hex
        next_request_id = "policy-gateway-allow-02"
        next_payload = agent_request_payload(
            org,
            agent["id"],
            "read",
            f"agent:{agent['id']}",
            None,
            None,
            capability["id"],
            next_request_id,
            next_nonce,
            timestamp,
        )
        allowed = gateway_execute(
            AgentActionIn(
                **{
                    **action.model_dump(),
                    "request_id": next_request_id,
                    "nonce": next_nonce,
                    "signature": base64.urlsafe_b64encode(private.sign(next_payload))
                    .decode()
                    .rstrip("="),
                }
            ),
            db,
        )
        assert allowed["decision"] == "ALLOW"


def test_audited_security_events_create_user_scoped_notifications():
    org = "notification-org"
    first = User(
        id="notification-user-1",
        email="one@example.test",
        password_hash="not-used",
        active=True,
    )
    second = User(
        id="notification-user-2",
        email="two@example.test",
        password_hash="not-used",
        active=True,
    )
    other = User(
        id="notification-user-other",
        email="other@example.test",
        password_hash="not-used",
        active=True,
    )
    with SessionLocal() as db:
        db.add_all(
            [
                first,
                second,
                other,
                Organization(id=org, name="Notification org"),
                Organization(id="other-notification-org", name="Other org"),
            ]
        )
        db.flush()
        db.add_all(
            [
                Membership(
                    id="notification-membership-1",
                    user_id=first.id,
                    organization_id=org,
                    role="Owner",
                ),
                Membership(
                    id="notification-membership-2",
                    user_id=second.id,
                    organization_id=org,
                    role="Viewer",
                ),
                Membership(
                    id="notification-membership-other",
                    user_id=other.id,
                    organization_id="other-notification-org",
                    role="Owner",
                ),
            ]
        )
        db.commit()
        create_agent(AgentIn(name="notification-agent"), org, db, actor(org))
        first_notifications = db.scalars(
            select(Notification).where(Notification.user_id == first.id)
        ).all()
        second_notifications = db.scalars(
            select(Notification).where(Notification.user_id == second.id)
        ).all()
        other_notifications = db.scalars(
            select(Notification).where(Notification.user_id == other.id)
        ).all()
        assert len(first_notifications) == 1
        assert first_notifications[0].title == "Agent registered"
        assert len(second_notifications) == 1
        assert other_notifications == []


def test_expired_approval_is_closed_in_inbox_and_gateway():
    org = "approval-expiry-org"
    with SessionLocal() as db:
        pending = Approval(
            id=str(uuid.uuid4()),
            organization_id=org,
            agent_id="expired-agent",
            requested_by_user_id="requester",
            action="transfer",
            resource="wallet:expired-wallet",
            amount_minor=150,
            reason="expired request",
            status="pending",
            created_at=datetime.now(UTC) - timedelta(hours=1),
            expires_at=datetime.now(UTC) - timedelta(minutes=30),
        )
        approved = Approval(
            id=str(uuid.uuid4()),
            organization_id=org,
            agent_id="expired-agent",
            requested_by_user_id="requester",
            action="transfer",
            resource="wallet:expired-wallet",
            amount_minor=150,
            reason="expired approval",
            status="approved",
            created_at=datetime.now(UTC) - timedelta(hours=1),
            expires_at=datetime.now(UTC) - timedelta(minutes=30),
        )
        db.add_all([pending, approved])
        db.commit()
        view = list_approvals(org, db)
        assert (
            next(item for item in view if item["id"] == pending.id)["status"]
            == "expired"
        )
        assert (
            _approved_transfer(
                db, org, "expired-agent", "expired-wallet", 150, approved.id
            )
            is None
        )


def test_live_notification_http_and_websocket_flow():
    with TestClient(app) as client:
        preauth_csrf = client.get("/api/auth/csrf").json()["csrf_token"]
        registration = client.post(
            "/api/auth/register",
            headers={"x-csrf-token": preauth_csrf},
            json={
                "email": "notification-live@example.test",
                "password": "a-long-enough-test-password",
                "organization_name": "Live notification test",
            },
        )
        assert registration.status_code == 201
        csrf = registration.json()["csrf_token"]
        agent = client.post(
            "/api/agents",
            headers={"x-csrf-token": csrf},
            json={"name": "live-notification-agent", "description": ""},
        )
        assert agent.status_code == 201

        inbox = client.get("/api/notifications")
        assert inbox.status_code == 200
        assert inbox.json()["unread_count"] == 1
        notice = inbox.json()["items"][0]
        assert notice["title"] == "Agent registered"

        with client.websocket_connect(
            "/api/notifications/stream",
            headers={"origin": "http://localhost:3000"},
        ) as socket:
            live_notice = socket.receive_json()
            assert live_notice["id"] == notice["id"]

        marked = client.post(
            f"/api/notifications/{notice['id']}/read",
            headers={"x-csrf-token": csrf},
        )
        assert marked.status_code == 200
        assert marked.json()["read_at"] is not None
        assert client.get("/api/notifications").json()["unread_count"] == 0


def test_owner_can_rename_organization_and_other_roles_cannot():
    org = "organization-settings-org"
    with SessionLocal() as db:
        db.add(Organization(id=org, name="Old organization name"))
        db.commit()
        changed = update_organization(
            OrganizationUpdate(name="New organization name"), org, db, actor(org)
        )
        assert changed["name"] == "New organization name"
        with pytest.raises(HTTPException) as denied:
            update_organization(
                OrganizationUpdate(name="Unauthorized change"),
                org,
                db,
                actor(org, "Developer"),
            )
        assert denied.value.status_code == 403


def test_registration_policy_approval_and_revocation_flow():
    org = "workflow-org"
    with SessionLocal() as db:
        agent = create_agent(
            AgentIn(name="agent-alpha", description="test identity"),
            org,
            db,
            actor(org, "Developer"),
        )
        assert "private_key_once" in agent
        assert "private_key" not in str(get_agent(db, org, agent["id"]).public_key)

        action = DecisionIn(
            agent_id=agent["id"],
            action="transfer",
            resource="wallet:ops",
            amount_minor=500,
        )
        assert evaluate(action, org, db, actor(org))["decision"] == "REQUIRE_APPROVAL"
        approval = create_approval(
            ApprovalIn(
                agent_id=agent["id"],
                action="transfer",
                resource="wallet:ops",
                amount_minor=500,
            ),
            org,
            db,
            actor(org, "Developer"),
        )
        with pytest.raises(HTTPException) as self_approval:
            decide_approval(
                approval["id"],
                ApprovalDecision(decision="approved"),
                org,
                db,
                actor(org),
            )
        assert self_approval.value.status_code == 403
        decide_approval(
            approval["id"],
            ApprovalDecision(decision="approved"),
            org,
            db,
            actor(org, "Owner", "independent-approver"),
        )
        assert (
            evaluate(
                DecisionIn(**{**action.model_dump(), "approval_id": approval["id"]}),
                org,
                db,
                actor(org),
            )["decision"]
            == "ALLOW"
        )

        revoke_agent(agent["id"], org, db, actor(org, "Security Analyst"))
        assert evaluate(action, org, db, actor(org))["reason_code"] == "AGENT_REVOKED"
        assert verify_audit(org, db)["valid"] is True


def test_credential_rotation_invalidates_old_key_and_capability_chain():
    org = "rotation-org"
    with SessionLocal() as db:
        agent = create_agent(
            AgentIn(name="rotate-me"), org, db, actor(org, "Developer")
        )
        wallet = create_wallet(
            WalletIn(name="rotation wallet", opening_balance_minor=100),
            org,
            db,
            actor(org),
        )
        capability_id = root_capability(agent["id"], wallet["id"], org, db)
        old_private = serialization.load_pem_private_key(
            agent["private_key_once"].encode(), password=None
        )
        old_public = get_agent(db, org, agent["id"]).public_key
        rotated = rotate_agent_credentials(
            agent["id"], org, db, actor(org, "Security Analyst")
        )

        assert rotated["private_key_once"] != agent["private_key_once"]
        assert rotated["public_key"] != old_public
        assert rotated["revoked_capability_count"] == 1
        assert db.get(Capability, capability_id).revoked is True
        with pytest.raises(HTTPException):
            _verify_signature(
                b"old identity proof",
                base64.urlsafe_b64encode(old_private.sign(b"old identity proof"))
                .decode()
                .rstrip("="),
                serialization.load_pem_public_key(rotated["public_key"].encode()),
            )
        assert verify_audit(org, db)["valid"] is True


def test_ledger_idempotency_and_balance():
    org = "workflow-org"
    with SessionLocal() as db:
        agent = create_agent(
            AgentIn(name="ledger-agent"), org, db, actor(org, "Developer")
        )
        wallet = create_wallet(
            WalletIn(name="test wallet", opening_balance_minor=1000),
            org,
            db,
            actor(org),
        )
        capability_id = root_capability(agent["id"], wallet["id"], org, db)
        denied_body = signed_transfer(
            agent, org, wallet["id"], capability_id, 300, "unapproved", "test-key-0001"
        )
        with pytest.raises(HTTPException) as denied:
            transfer(wallet["id"], denied_body, org, db, actor(org, "Developer"))
        assert denied.value.status_code == 403
        approval = create_approval(
            ApprovalIn(
                agent_id=agent["id"],
                action="transfer",
                resource=f"wallet:{wallet['id']}",
                amount_minor=300,
            ),
            org,
            db,
            actor(org, "Developer"),
        )
        decide_approval(
            approval["id"],
            ApprovalDecision(decision="approved"),
            org,
            db,
            actor(org, "Owner", "independent-approver"),
        )
        body = signed_transfer(
            agent,
            org,
            wallet["id"],
            capability_id,
            300,
            approval["id"],
            "test-key-0001",
        )
        first = transfer(wallet["id"], body, org, db, actor(org, "Developer"))
        second = transfer(
            wallet["id"],
            signed_transfer(
                agent,
                org,
                wallet["id"],
                capability_id,
                300,
                approval["id"],
                "test-key-0001",
            ),
            org,
            db,
            actor(org, "Developer"),
        )
        assert first["entry_id"] == second["entry_id"]
        assert second["replayed"] is True
        assert db.get(Wallet, wallet["id"]).balance_minor == 700
        assert verify_audit(org, db)["verified_events"] == 6


def test_gateway_signature_capability_replay_and_delegation_attenuation():
    org = "gateway-org"
    with SessionLocal() as db:
        parent_agent = create_agent(
            AgentIn(name="parent-agent"), org, db, actor(org, "Developer")
        )
        child_agent = create_agent(
            AgentIn(name="child-agent"), org, db, actor(org, "Developer")
        )
        create_wallet(
            WalletIn(name="protected wallet", opening_balance_minor=10),
            org,
            db,
            actor(org),
        )
        parent = create_capability(
            CapabilityIn(
                subject_agent_id=parent_agent["id"],
                actions=["read", "delegate"],
                resources=["agent:*", "capability:*"],
                expires_at=datetime.now(UTC) + timedelta(hours=2),
            ),
            actor(org),
            db,
        )
        assert parent["id"]
        timestamp = int(datetime.now(UTC).timestamp())
        nonce = uuid.uuid4().hex
        child_id = str(uuid.uuid4())
        expiry = datetime.now(UTC) + timedelta(hours=1)
        private = serialization.load_pem_private_key(
            parent_agent["private_key_once"].encode(), password=None
        )
        payload = capability_payload(
            org,
            child_id,
            child_agent["id"],
            parent_agent["id"],
            parent["id"],
            ["read"],
            [f"agent:{child_agent['id']}"],
            None,
            expiry,
            "nexus-gateway",
            nonce,
            timestamp,
        )
        child_signature = (
            base64.urlsafe_b64encode(private.sign(payload)).decode().rstrip("=")
        )
        child = create_capability(
            CapabilityIn(
                id=child_id,
                subject_agent_id=child_agent["id"],
                issuer_agent_id=parent_agent["id"],
                parent_id=parent["id"],
                actions=["read"],
                resources=[f"agent:{child_agent['id']}"],
                expires_at=expiry,
                nonce=nonce,
                timestamp=timestamp,
                signature=child_signature,
            ),
            actor(org),
            db,
        )
        with pytest.raises(HTTPException) as escalation:
            create_capability(
                CapabilityIn(
                    subject_agent_id=child_agent["id"],
                    issuer_agent_id=parent_agent["id"],
                    parent_id=parent["id"],
                    actions=["read"],
                    resources=["wallet:*"],
                    expires_at=expiry,
                    nonce=uuid.uuid4().hex,
                    timestamp=timestamp,
                    signature="A" * 86,
                ),
                actor(org),
                db,
            )
        assert escalation.value.status_code == 403
        cap_nonce = uuid.uuid4().hex
        request_id = "gateway-read-0001"
        request_timestamp = int(datetime.now(UTC).timestamp())
        request_payload = agent_request_payload(
            org,
            child_agent["id"],
            "read",
            f"agent:{child_agent['id']}",
            None,
            None,
            child["id"],
            request_id,
            cap_nonce,
            request_timestamp,
        )
        child_private = serialization.load_pem_private_key(
            child_agent["private_key_once"].encode(), password=None
        )
        signature = (
            base64.urlsafe_b64encode(child_private.sign(request_payload))
            .decode()
            .rstrip("=")
        )
        action = AgentActionIn(
            organization_id=org,
            agent_id=child_agent["id"],
            capability_id=child["id"],
            action="read",
            resource=f"agent:{child_agent['id']}",
            request_id=request_id,
            nonce=cap_nonce,
            timestamp=request_timestamp,
            signature=signature,
        )
        with pytest.raises(HTTPException) as wrong_tenant:
            gateway_execute(
                AgentActionIn(
                    **{**action.model_dump(), "organization_id": "other-org"}
                ),
                db,
            )
        assert wrong_tenant.value.status_code == 404
        stale_timestamp = request_timestamp - 301
        stale_nonce = uuid.uuid4().hex
        stale_id = "gateway-stale-0001"
        stale_payload = agent_request_payload(
            org,
            child_agent["id"],
            "read",
            f"agent:{child_agent['id']}",
            None,
            None,
            child["id"],
            stale_id,
            stale_nonce,
            stale_timestamp,
        )
        stale_signature = (
            base64.urlsafe_b64encode(child_private.sign(stale_payload))
            .decode()
            .rstrip("=")
        )
        with pytest.raises(HTTPException) as stale:
            gateway_execute(
                AgentActionIn(
                    organization_id=org,
                    agent_id=child_agent["id"],
                    capability_id=child["id"],
                    action="read",
                    resource=f"agent:{child_agent['id']}",
                    request_id=stale_id,
                    nonce=stale_nonce,
                    timestamp=stale_timestamp,
                    signature=stale_signature,
                ),
                db,
            )
        assert stale.value.status_code == 401
        with pytest.raises(HTTPException) as tampered:
            gateway_execute(
                AgentActionIn(**{**action.model_dump(), "resource": "wallets"}), db
            )
        assert tampered.value.status_code == 401
        assert gateway_execute(action, db)["result"]["id"] == child_agent["id"]
        with pytest.raises(HTTPException) as replay:
            gateway_execute(action, db)
        assert replay.value.status_code == 409

        revoke_capability(parent["id"], actor(org), db)
        fresh_nonce = uuid.uuid4().hex
        fresh_request = "gateway-read-0002"
        fresh_timestamp = int(datetime.now(UTC).timestamp())
        fresh_payload = agent_request_payload(
            org,
            child_agent["id"],
            "read",
            f"agent:{child_agent['id']}",
            None,
            None,
            child["id"],
            fresh_request,
            fresh_nonce,
            fresh_timestamp,
        )
        fresh_signature = (
            base64.urlsafe_b64encode(child_private.sign(fresh_payload))
            .decode()
            .rstrip("=")
        )
        with pytest.raises(HTTPException) as revoked:
            gateway_execute(
                AgentActionIn(
                    **{
                        **action.model_dump(),
                        "request_id": fresh_request,
                        "nonce": fresh_nonce,
                        "timestamp": fresh_timestamp,
                        "signature": fresh_signature,
                    }
                ),
                db,
            )
        assert revoked.value.status_code == 403


def test_redis_nonce_storage_is_atomic_and_expires(monkeypatch):
    class FakeRedis:
        def __init__(self):
            self.keys = set()
            self.expiries = []

        def set(self, key, value, nx, ex):
            assert nx is True
            self.expiries.append(ex)
            if key in self.keys:
                return None
            self.keys.add(key)
            return True

    from app import main

    fake = FakeRedis()
    monkeypatch.setattr(main, "redis_client", fake)
    with SessionLocal() as db:
        agent = create_agent(
            AgentIn(name="redis-agent"),
            "redis-org",
            db,
            actor("redis-org", "Developer"),
        )
        consume_agent_nonce(
            db, "redis-org", agent["id"], "one-time-nonce-0001", "request-0001"
        )
        with pytest.raises(HTTPException) as replay:
            consume_agent_nonce(
                db, "redis-org", agent["id"], "one-time-nonce-0001", "request-0002"
            )
        assert replay.value.status_code == 409
        assert fake.expiries == [600, 600]


def test_memory_owner_scope_and_tenant_lookup():
    with SessionLocal() as db:
        first = create_agent(
            AgentIn(name="agent-first"), "tenant-a", db, actor("tenant-a", "Developer")
        )
        second = create_agent(
            AgentIn(name="agent-second"), "tenant-a", db, actor("tenant-a", "Developer")
        )
        add_memory(
            first["id"],
            MemoryIn(content="private note"),
            "tenant-a",
            db,
            actor("tenant-a", "Developer"),
        )
        assert len(list_memory(first["id"], "tenant-a", db)) == 1
        assert list_memory(second["id"], "tenant-a", db) == []
        with pytest.raises(HTTPException) as exc:
            get_agent(db, "tenant-b", first["id"])
        assert exc.value.status_code == 404


def test_task_queue_is_tenant_scoped_and_cancellable_without_execution():
    org = "task-org"
    with SessionLocal() as db:
        agent = create_agent(
            AgentIn(name="task-agent"), org, db, actor(org, "Developer")
        )
        queued = create_task(
            TaskIn(
                title="Review a record",
                instructions="Read only; do not modify external data.",
                assigned_agent_id=agent["id"],
            ),
            org,
            db,
            actor(org, "Developer"),
        )
        assert queued["status"] == "queued"
        assert queued["execution_enabled"] is False
        assert queued["worker_status"] == "unavailable"
        assert len(list_tasks(org, db)) == 1
        assert get_task(queued["id"], org, db)["assigned_agent_id"] == agent["id"]
        with pytest.raises(HTTPException) as hidden:
            get_task(queued["id"], "other-task-org", db)
        assert hidden.value.status_code == 404
        cancelled = cancel_task(queued["id"], org, db, actor(org, "Developer"))
        assert cancelled["status"] == "cancelled"
        with pytest.raises(HTTPException) as duplicate_cancel:
            cancel_task(queued["id"], org, db, actor(org, "Developer"))
        assert duplicate_cancel.value.status_code == 409
        timeline = task_timeline(queued["id"], org, db)
        assert [event["event_type"] for event in timeline["events"]] == [
            "task.queued",
            "task.cancelled",
        ]
        with pytest.raises(HTTPException) as hidden_timeline:
            task_timeline(queued["id"], "other-task-org", db)
        assert hidden_timeline.value.status_code == 404
        assert verify_audit(org, db)["valid"] is True


def test_audit_event_detail_is_organization_scoped():
    org = "audit-detail-org"
    with SessionLocal() as db:
        agent = create_agent(
            AgentIn(name="audit-detail-agent"), org, db, actor(org, "Developer")
        )
        event_id = db.scalar(
            select(AuditEvent.id).where(AuditEvent.organization_id == org)
        )
        assert event_id
        assert get_audit_event(event_id, org, db)["payload"]["agent_id"] == agent["id"]
        with pytest.raises(HTTPException) as hidden:
            get_audit_event(event_id, "other-audit-org", db)
        assert hidden.value.status_code == 404


def test_policy_fail_closed_and_exact_approval_binding():
    class Approved:
        status = "approved"
        action = "transfer"
        resource = "wallet:ops"
        amount_minor = 25

    assert policy_decision("active", "run_shell", "host", None)["decision"] == "DENY"
    assert (
        policy_decision("active", "transfer", "wallet:ops", Approved(), 25)["decision"]
        == "ALLOW"
    )
    assert (
        policy_decision("active", "transfer", "wallet:ops", Approved(), 26)["decision"]
        == "REQUIRE_APPROVAL"
    )
    assert (
        policy_decision("active", "delete", "wallet:ops", Approved())["decision"]
        == "REQUIRE_APPROVAL"
    )

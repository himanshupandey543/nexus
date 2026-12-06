import os
import uuid
from datetime import UTC, datetime

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError

POSTGRES_URL = os.getenv("NEXUS_TEST_POSTGRES_URL", "")
pytestmark = pytest.mark.skipif(
    not POSTGRES_URL,
    reason="Set NEXUS_TEST_POSTGRES_URL to a migrated PostgreSQL runtime-role URL",
)


def test_postgres_forces_tenant_row_isolation_for_runtime_role():
    engine = create_engine(POSTGRES_URL, pool_pre_ping=True)
    org_a, org_b = str(uuid.uuid4()), str(uuid.uuid4())
    agent_a, agent_b = str(uuid.uuid4()), str(uuid.uuid4())
    created_at = datetime.now(UTC)
    try:
        with engine.begin() as connection:
            bypass = connection.scalar(
                text("SELECT rolbypassrls FROM pg_roles WHERE rolname = current_user")
            )
            assert bypass is False
            enabled, forced = connection.execute(
                text(
                    "SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE oid = 'agents'::regclass"
                )
            ).one()
            assert enabled is True and forced is True
            connection.execute(
                text("SELECT set_config('nexus.organization_id', :org, true)"),
                {"org": org_a},
            )
            connection.execute(
                text(
                    "INSERT INTO agents (id, organization_id, name, description, public_key, status, created_at) VALUES (:id, :org, 'tenant-a-agent', '', 'test-public-key', 'active', :created_at)"
                ),
                {"id": agent_a, "org": org_a, "created_at": created_at},
            )

        with engine.begin() as connection:
            connection.execute(
                text("SELECT set_config('nexus.organization_id', :org, true)"),
                {"org": org_b},
            )
            connection.execute(
                text(
                    "INSERT INTO agents (id, organization_id, name, description, public_key, status, created_at) VALUES (:id, :org, 'tenant-b-agent', '', 'test-public-key', 'active', :created_at)"
                ),
                {"id": agent_b, "org": org_b, "created_at": created_at},
            )

        with engine.begin() as connection:
            connection.execute(
                text("SELECT set_config('nexus.organization_id', :org, true)"),
                {"org": org_a},
            )
            visible = connection.scalars(
                text("SELECT id FROM agents ORDER BY id")
            ).all()
            assert visible == [agent_a]

        with pytest.raises(DBAPIError), engine.begin() as connection:
            connection.execute(
                text("SELECT set_config('nexus.organization_id', :org, true)"),
                {"org": org_a},
            )
            connection.execute(
                text(
                    "INSERT INTO agents (id, organization_id, name, description, public_key, status, created_at) VALUES (:id, :org, 'cross-tenant-agent', '', 'test-public-key', 'active', :created_at)"
                ),
                {"id": str(uuid.uuid4()), "org": org_b, "created_at": created_at},
            )
    finally:
        for org_id in (org_a, org_b):
            with engine.begin() as connection:
                connection.execute(
                    text("SELECT set_config('nexus.organization_id', :org, true)"),
                    {"org": org_id},
                )
                connection.execute(
                    text("DELETE FROM agents WHERE organization_id = :org"),
                    {"org": org_id},
                )
        engine.dispose()

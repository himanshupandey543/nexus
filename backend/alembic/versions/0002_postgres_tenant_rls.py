"""Enable and force tenant row-level security in PostgreSQL."""

from alembic import op

revision = "0002_postgres_tenant_rls"
down_revision = "0001_initial_schema"
branch_labels = None
depends_on = None

TABLES = (
    "agents",
    "agent_nonces",
    "capabilities",
    "approvals",
    "wallets",
    "ledger_entries",
    "memories",
    "audit_events",
)


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return
    op.execute(
        "ALTER TABLE ledger_entries ADD COLUMN IF NOT EXISTS agent_id VARCHAR(36) REFERENCES agents(id)"
    )
    op.execute(
        "CREATE INDEX IF NOT EXISTS ix_ledger_entries_agent_id ON ledger_entries(agent_id)"
    )
    for table in TABLES:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY nexus_tenant_isolation ON {table} USING (organization_id = current_setting('nexus.organization_id', true)) WITH CHECK (organization_id = current_setting('nexus.organization_id', true))"
        )
        op.execute(
            f"GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE {table} TO nexus_app"
        )
    op.execute("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO nexus_app")


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return
    for table in reversed(TABLES):
        op.execute(f"DROP POLICY IF EXISTS nexus_tenant_isolation ON {table}")
        op.execute(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY")

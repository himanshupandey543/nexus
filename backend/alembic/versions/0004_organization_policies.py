"""Add organization-scoped restrictive policy rules."""

import sqlalchemy as sa

from alembic import op

revision = "0004_organization_policies"
down_revision = "0003_tasks_and_executions"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "policies",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("organization_id", sa.String(100), nullable=False),
        sa.Column(
            "created_by_user_id",
            sa.String(36),
            sa.ForeignKey("users.id"),
            nullable=False,
        ),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("action", sa.String(100), nullable=False),
        sa.Column("resource_prefix", sa.String(240), nullable=False),
        sa.Column("max_amount_minor", sa.Integer(), nullable=True),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    for column in (
        "organization_id",
        "created_by_user_id",
        "enabled",
        "created_at",
    ):
        op.create_index(f"ix_policies_{column}", "policies", [column])
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("ALTER TABLE policies ENABLE ROW LEVEL SECURITY")
        op.execute("ALTER TABLE policies FORCE ROW LEVEL SECURITY")
        op.execute(
            "CREATE POLICY nexus_tenant_isolation ON policies USING (organization_id = current_setting('nexus.organization_id', true)) WITH CHECK (organization_id = current_setting('nexus.organization_id', true))"
        )
        op.execute(
            "GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE policies TO nexus_app"
        )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("DROP POLICY IF EXISTS nexus_tenant_isolation ON policies")
        op.execute("ALTER TABLE policies NO FORCE ROW LEVEL SECURITY")
        op.execute("ALTER TABLE policies DISABLE ROW LEVEL SECURITY")
    op.drop_table("policies")

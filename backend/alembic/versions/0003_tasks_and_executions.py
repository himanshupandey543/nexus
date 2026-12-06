"""Add organization-scoped task and execution records."""

import sqlalchemy as sa

from alembic import op

revision = "0003_tasks_and_executions"
down_revision = "0002_postgres_tenant_rls"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "tasks",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("organization_id", sa.String(100), nullable=False),
        sa.Column(
            "created_by_user_id",
            sa.String(36),
            sa.ForeignKey("users.id"),
            nullable=False,
        ),
        sa.Column(
            "assigned_agent_id",
            sa.String(36),
            sa.ForeignKey("agents.id"),
            nullable=True,
        ),
        sa.Column("title", sa.String(160), nullable=False),
        sa.Column("instructions", sa.Text(), nullable=False),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    for column in (
        "organization_id",
        "created_by_user_id",
        "assigned_agent_id",
        "status",
        "created_at",
    ):
        op.create_index(f"ix_tasks_{column}", "tasks", [column])
    op.create_table(
        "executions",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("organization_id", sa.String(100), nullable=False),
        sa.Column("task_id", sa.String(36), sa.ForeignKey("tasks.id"), nullable=False),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("exit_code", sa.Integer(), nullable=True),
        sa.Column("stdout", sa.Text(), nullable=False),
        sa.Column("stderr", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    for column in ("organization_id", "task_id", "status", "created_at"):
        op.create_index(f"ix_executions_{column}", "executions", [column])
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        for table in ("tasks", "executions"):
            op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
            op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
            op.execute(
                f"CREATE POLICY nexus_tenant_isolation ON {table} USING (organization_id = current_setting('nexus.organization_id', true)) WITH CHECK (organization_id = current_setting('nexus.organization_id', true))"
            )
            op.execute(
                f"GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE {table} TO nexus_app"
            )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        for table in ("executions", "tasks"):
            op.execute(f"DROP POLICY IF EXISTS nexus_tenant_isolation ON {table}")
            op.execute(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY")
            op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY")
    op.drop_table("executions")
    op.drop_table("tasks")

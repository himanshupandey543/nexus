"""Persist user-scoped notifications linked to audit events."""

import sqlalchemy as sa

from alembic import op

revision = "0005_persisted_notifications"
down_revision = "0004_organization_policies"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "notifications",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("organization_id", sa.String(100), nullable=False),
        sa.Column("user_id", sa.String(36), sa.ForeignKey("users.id"), nullable=False),
        sa.Column(
            "event_id",
            sa.String(36),
            sa.ForeignKey("audit_events.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("event_type", sa.String(100), nullable=False),
        sa.Column("title", sa.String(160), nullable=False),
        sa.Column("summary", sa.String(500), nullable=False),
        sa.Column("severity", sa.String(20), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("read_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("user_id", "event_id", name="uq_notification_user_event"),
    )
    for column in ("organization_id", "user_id", "event_id", "created_at"):
        op.create_index(f"ix_notifications_{column}", "notifications", [column])
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("ALTER TABLE notifications ENABLE ROW LEVEL SECURITY")
        op.execute("ALTER TABLE notifications FORCE ROW LEVEL SECURITY")
        op.execute(
            "CREATE POLICY nexus_tenant_isolation ON notifications USING (organization_id = current_setting('nexus.organization_id', true)) WITH CHECK (organization_id = current_setting('nexus.organization_id', true))"
        )
        op.execute(
            "GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE notifications TO nexus_app"
        )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("DROP POLICY IF EXISTS nexus_tenant_isolation ON notifications")
        op.execute("ALTER TABLE notifications NO FORCE ROW LEVEL SECURITY")
        op.execute("ALTER TABLE notifications DISABLE ROW LEVEL SECURITY")
    op.drop_table("notifications")

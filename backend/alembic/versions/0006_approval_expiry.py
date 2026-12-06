"""Add an expiry timestamp to approvals."""

import sqlalchemy as sa

from alembic import op

revision = "0006_approval_expiry"
down_revision = "0005_persisted_notifications"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("approvals", sa.Column("expires_at", sa.DateTime(timezone=True)))
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute(
            "UPDATE approvals SET expires_at = created_at + INTERVAL '30 minutes' WHERE expires_at IS NULL"
        )
    elif bind.dialect.name == "sqlite":
        op.execute(
            "UPDATE approvals SET expires_at = datetime(created_at, '+30 minutes') WHERE expires_at IS NULL"
        )
    op.create_index("ix_approvals_expires_at", "approvals", ["expires_at"])


def downgrade() -> None:
    op.drop_index("ix_approvals_expires_at", table_name="approvals")
    op.drop_column("approvals", "expires_at")

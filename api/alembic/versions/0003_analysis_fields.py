"""analyses: raw message, summary columns, owner required

Revision ID: 0003
Revises: 0002
Create Date: 2026-11-29
"""
import sqlalchemy as sa
from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Phase 1 dev-only ping rows have no owner and no message
    op.execute("DELETE FROM analyses WHERE source = 'ping' OR user_id IS NULL")
    op.alter_column("analyses", "user_id", nullable=False)
    op.add_column("analyses", sa.Column("raw_message", sa.LargeBinary, nullable=False))
    op.add_column("analyses", sa.Column("filename", sa.String(255)))
    op.add_column("analyses", sa.Column("subject", sa.Text))
    op.add_column("analyses", sa.Column("from_addr", sa.String(320)))
    op.add_column("analyses", sa.Column("score", sa.Integer))
    op.add_column("analyses", sa.Column("level", sa.String(16)))


def downgrade() -> None:
    for col in ("level", "score", "from_addr", "subject", "filename", "raw_message"):
        op.drop_column("analyses", col)
    op.alter_column("analyses", "user_id", nullable=True)

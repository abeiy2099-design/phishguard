"""analyses: final verdict column

Revision ID: 0004
Revises: 0003
Create Date: 2026-11-29
"""
import sqlalchemy as sa
from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("analyses", sa.Column("verdict", sa.String(16)))


def downgrade() -> None:
    op.drop_column("analyses", "verdict")

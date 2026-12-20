"""Add persistent admin login rate limits.

Revision ID: 0003_admin_login_rate_limits
Revises: 0002_admin_auth
"""

import sqlalchemy as sa

from alembic import op

revision = "0003_admin_login_rate_limits"
down_revision = "0002_admin_auth"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "admin_login_rate_limits",
        sa.Column("email_key", sa.String(320), primary_key=True, nullable=False),
        sa.Column("window_started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("failed_attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("locked_until", sa.DateTime(timezone=True)),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )


def downgrade() -> None:
    op.drop_table("admin_login_rate_limits")

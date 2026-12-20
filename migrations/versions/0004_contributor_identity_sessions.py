"""Add canonical contributor authorization profiles and sessions.

Revision ID: 0004_contributor_identity_sessions
Revises: 0003_admin_login_rate_limits
"""
from alembic import op
import sqlalchemy as sa

revision = "0004_contributor_identity_sessions"
down_revision = "0003_admin_login_rate_limits"
branch_labels = None
depends_on = None

ROLE_VALUES = ("CONTRIBUTOR", "VALIDATOR", "RESEARCHER", "EXPERT", "ADMIN", "SUPER_ADMIN")


def upgrade() -> None:
    op.create_table(
        "contributor_accounts",
        sa.Column(
            "contributor_id",
            sa.Uuid(),
            sa.ForeignKey("contributors.id", ondelete="RESTRICT"),
            primary_key=True,
            nullable=False,
        ),
        sa.Column(
            "role",
            sa.Enum(*ROLE_VALUES, name="contributor_role", native_enum=False, length=24),
            nullable=False,
            server_default="CONTRIBUTOR",
        ),
        sa.Column("contributor_level", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("is_suspended", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.CheckConstraint("contributor_level >= 0", name="ck_contributor_account_level_nonnegative"),
    )
    op.create_table(
        "contributor_sessions",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column(
            "contributor_id",
            sa.Uuid(),
            sa.ForeignKey("contributors.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("token_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True)),
    )
    op.create_index(
        "ix_contributor_sessions_account_expiry",
        "contributor_sessions",
        ["contributor_id", "expires_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_contributor_sessions_account_expiry", table_name="contributor_sessions")
    op.drop_table("contributor_sessions")
    op.drop_table("contributor_accounts")

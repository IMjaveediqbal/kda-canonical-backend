"""Add encrypted TOTP MFA and recovery-code state to canonical accounts.

Revision ID: 0005_account_mfa
Revises: 0004_shared_identity_accounts
"""

import sqlalchemy as sa
from alembic import op

revision = "0005_account_mfa"
down_revision = "0004_shared_identity_accounts"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("user_accounts", sa.Column("mfa_secret_encrypted", sa.String(512), nullable=True))
    op.add_column("user_accounts", sa.Column("mfa_pending_secret_encrypted", sa.String(512), nullable=True))
    op.add_column("user_accounts", sa.Column("mfa_pending_expires_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("user_accounts", sa.Column("mfa_last_totp_counter", sa.BigInteger(), nullable=True))
    op.add_column(
        "user_accounts",
        sa.Column("mfa_recovery_code_hashes", sa.JSON(), nullable=False, server_default=sa.text("'[]'")),
    )
    op.add_column(
        "user_accounts",
        sa.Column("mfa_failed_attempts", sa.Integer(), nullable=False, server_default="0"),
    )
    op.add_column("user_accounts", sa.Column("mfa_locked_until", sa.DateTime(timezone=True), nullable=True))
    op.create_check_constraint(
        "ck_user_accounts_mfa_failed_attempts_nonnegative",
        "user_accounts",
        "mfa_failed_attempts >= 0",
    )


def downgrade() -> None:
    op.drop_constraint("ck_user_accounts_mfa_failed_attempts_nonnegative", "user_accounts", type_="check")
    op.drop_column("user_accounts", "mfa_locked_until")
    op.drop_column("user_accounts", "mfa_failed_attempts")
    op.drop_column("user_accounts", "mfa_recovery_code_hashes")
    op.drop_column("user_accounts", "mfa_last_totp_counter")
    op.drop_column("user_accounts", "mfa_pending_expires_at")
    op.drop_column("user_accounts", "mfa_pending_secret_encrypted")
    op.drop_column("user_accounts", "mfa_secret_encrypted")

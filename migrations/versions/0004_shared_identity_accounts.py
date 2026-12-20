"""Add canonical shared identity account schema.

Revision ID: 0004_shared_identity_accounts
Revises: 0003_admin_login_rate_limits

This migration is additive. It creates the canonical account/link/session schema
and nullable bridges from the legacy Contributor and AdminUser rows. It does not
merge identities or backfill account links; that requires verified ownership
and a separately reviewed migration procedure.
"""

import sqlalchemy as sa
from alembic import op

revision = "0004_shared_identity_accounts"
down_revision = "0003_admin_login_rate_limits"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "user_accounts",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("email", sa.String(320), nullable=True),
        sa.Column("username", sa.String(100), nullable=True),
        sa.Column("display_name", sa.String(160), nullable=True),
        sa.Column("password_hash", sa.String(255), nullable=True),
        sa.Column("password_hash_scheme", sa.String(24), nullable=True),
        sa.Column("role", sa.String(24), nullable=False, server_default="CONTRIBUTOR"),
        sa.Column("contributor_level", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("status", sa.String(20), nullable=False, server_default="ACTIVE"),
        sa.Column("email_verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("mfa_enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("email", name="uq_user_accounts_email"),
        sa.UniqueConstraint("username", name="uq_user_accounts_username"),
        sa.CheckConstraint("contributor_level >= 0", name="ck_user_accounts_contributor_level_nonnegative"),
        sa.CheckConstraint(
            "password_hash_scheme IS NULL OR password_hash_scheme IN ('ARGON2ID', 'BCRYPT')",
            name="ck_user_accounts_password_hash_scheme",
        ),
    )

    op.create_table(
        "identity_provider_links",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("user_account_id", sa.Uuid(), sa.ForeignKey("user_accounts.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("provider", sa.String(40), nullable=False),
        sa.Column("issuer", sa.String(255), nullable=False),
        sa.Column("provider_subject", sa.String(255), nullable=False),
        sa.Column("linked_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("linked_by", sa.String(128), nullable=True),
        sa.Column("verification_method", sa.String(80), nullable=False),
        sa.Column("provenance", sa.JSON(), nullable=False, server_default=sa.text("'{}'")),
        sa.UniqueConstraint("provider", "issuer", "provider_subject", name="uq_identity_provider_subject"),
    )
    op.create_index("ix_identity_provider_links_user", "identity_provider_links", ["user_account_id"])

    op.create_table(
        "user_sessions",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("user_account_id", sa.Uuid(), sa.ForeignKey("user_accounts.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("token_hash", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("mfa_authenticated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("auth_strength", sa.String(32), nullable=False, server_default="PASSWORD"),
        sa.UniqueConstraint("token_hash", name="uq_user_sessions_token_hash"),
    )
    op.create_index("ix_user_sessions_account_expiry", "user_sessions", ["user_account_id", "expires_at"])

    # Audit history is append-only: the database rejects updates and deletes.
    op.execute(
        """
        CREATE OR REPLACE FUNCTION prevent_audit_event_mutation()
        RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'audit_events are append-only';
        END;
        $$ LANGUAGE plpgsql
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_audit_events_append_only
        BEFORE UPDATE OR DELETE ON audit_events
        FOR EACH ROW EXECUTE FUNCTION prevent_audit_event_mutation()
        """
    )

    op.add_column("contributors", sa.Column("user_account_id", sa.Uuid(), nullable=True))
    op.create_foreign_key(
        "fk_contributors_user_account_id",
        "contributors",
        "user_accounts",
        ["user_account_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_index("ix_contributors_user_account_id", "contributors", ["user_account_id"])

    op.add_column("admin_users", sa.Column("user_account_id", sa.Uuid(), nullable=True))
    op.create_foreign_key(
        "fk_admin_users_user_account_id",
        "admin_users",
        "user_accounts",
        ["user_account_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_index("ix_admin_users_user_account_id", "admin_users", ["user_account_id"])


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS trg_audit_events_append_only ON audit_events")
    op.execute("DROP FUNCTION IF EXISTS prevent_audit_event_mutation()")

    op.drop_index("ix_admin_users_user_account_id", table_name="admin_users")
    op.drop_constraint("fk_admin_users_user_account_id", "admin_users", type_="foreignkey")
    op.drop_column("admin_users", "user_account_id")

    op.drop_index("ix_contributors_user_account_id", table_name="contributors")
    op.drop_constraint("fk_contributors_user_account_id", "contributors", type_="foreignkey")
    op.drop_column("contributors", "user_account_id")

    op.drop_index("ix_user_sessions_account_expiry", table_name="user_sessions")
    op.drop_table("user_sessions")
    op.drop_index("ix_identity_provider_links_user", table_name="identity_provider_links")
    op.drop_table("identity_provider_links")
    op.drop_table("user_accounts")

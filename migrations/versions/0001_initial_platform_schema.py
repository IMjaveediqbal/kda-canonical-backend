"""Initial KDA platform data schema.

Revision ID: 0001_initial_platform_schema
Revises:
"""

import sqlalchemy as sa

from alembic import op

revision = "0001_initial_platform_schema"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "contributors",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("identity_provider", sa.String(40), nullable=False),
        sa.Column("provider_subject", sa.String(255), nullable=False),
        sa.Column("display_name", sa.String(160)),
        sa.Column("preferred_locale", sa.String(32)),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint("identity_provider", "provider_subject", name="uq_contributor_external_identity"),
    )

    op.create_table(
        "consent_evidence",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("contributor_id", sa.Uuid(), sa.ForeignKey("contributors.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("policy_version", sa.String(64), nullable=False),
        sa.Column("purpose", sa.String(80), nullable=False),
        sa.Column("granted", sa.Boolean(), nullable=False),
        sa.Column("captured_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("capture_method", sa.String(40), nullable=False),
        sa.Column("evidence_metadata", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_consent_evidence_contributor_id", "consent_evidence", ["contributor_id"])

    op.create_table(
        "contributions",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("contributor_id", sa.Uuid(), sa.ForeignKey("contributors.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("client_contribution_id", sa.String(128), nullable=False),
        sa.Column("consent_evidence_id", sa.Uuid(), sa.ForeignKey("consent_evidence.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint("contributor_id", "client_contribution_id", name="uq_contribution_client_id"),
    )
    op.create_index("ix_contributions_status_created", "contributions", ["status", "created_at"])

    op.create_table(
        "audio_assets",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("contribution_id", sa.Uuid(), sa.ForeignKey("contributions.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("asset_client_id", sa.String(128), nullable=False),
        sa.Column("storage_provider", sa.String(40)),
        sa.Column("object_key", sa.String(512)),
        sa.Column("object_version", sa.String(255)),
        sa.Column("expected_size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("verified_size_bytes", sa.BigInteger()),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("verified_sha256", sa.String(64)),
        sa.Column("content_type", sa.String(120), nullable=False),
        sa.Column("verified_at", sa.DateTime(timezone=True)),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint("contribution_id", "asset_client_id", name="uq_audio_asset_client_id"),
    )
    op.create_index("ix_audio_assets_sha256", "audio_assets", ["sha256"])

    op.create_table(
        "sync_receipts",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("contribution_id", sa.Uuid(), sa.ForeignKey("contributions.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("receipt_token", sa.String(96), nullable=False),
        sa.Column("verified_asset_count", sa.BigInteger(), nullable=False),
        sa.Column("receipt_payload", sa.JSON(), nullable=False),
        sa.Column("issued_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint("contribution_id", name="uq_sync_receipt_contribution"),
        sa.UniqueConstraint("receipt_token", name="uq_sync_receipt_token"),
    )

    op.create_table(
        "audit_events",
        sa.Column("id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("actor_type", sa.String(32), nullable=False),
        sa.Column("actor_id", sa.String(128)),
        sa.Column("action", sa.String(100), nullable=False),
        sa.Column("resource_type", sa.String(80), nullable=False),
        sa.Column("resource_id", sa.String(128)),
        sa.Column("request_id", sa.String(64)),
        sa.Column("event_metadata", sa.JSON(), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_audit_events_occurred_at", "audit_events", ["occurred_at"])


def downgrade() -> None:
    op.drop_index("ix_audit_events_occurred_at", table_name="audit_events")
    op.drop_table("audit_events")
    op.drop_table("sync_receipts")
    op.drop_index("ix_audio_assets_sha256", table_name="audio_assets")
    op.drop_table("audio_assets")
    op.drop_index("ix_contributions_status_created", table_name="contributions")
    op.drop_table("contributions")
    op.drop_index("ix_consent_evidence_contributor_id", table_name="consent_evidence")
    op.drop_table("consent_evidence")
    op.drop_table("contributors")

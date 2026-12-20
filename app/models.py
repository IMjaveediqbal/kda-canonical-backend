from __future__ import annotations

import enum
import uuid
from datetime import datetime

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    Enum,
    ForeignKey,
    Index,
    Integer,
    String,
    UniqueConstraint,
    Uuid,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base


class AdminLoginRateLimit(Base):
    __tablename__ = "admin_login_rate_limits"

    email_key: Mapped[str] = mapped_column(String(320), primary_key=True)
    window_started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    failed_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class ContributionStatus(str, enum.Enum):
    LOCAL_ONLY = "LOCAL_ONLY"
    QUEUED = "QUEUED"
    UPLOADING = "UPLOADING"
    VERIFYING = "VERIFYING"
    SYNCED = "SYNCED"
    FAILED = "FAILED"
    CONFLICT = "CONFLICT"
    PAUSED = "PAUSED"
    WITHDRAWN = "WITHDRAWN"


class Contributor(Base):
    """Legacy provider-linked contributor record retained during identity migration."""

    __tablename__ = "contributors"
    __table_args__ = (UniqueConstraint("identity_provider", "provider_subject", name="uq_contributor_external_identity"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    identity_provider: Mapped[str] = mapped_column(String(40), nullable=False)
    provider_subject: Mapped[str] = mapped_column(String(255), nullable=False)
    display_name: Mapped[str | None] = mapped_column(String(160))
    preferred_locale: Mapped[str | None] = mapped_column(String(32))
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now())

    contributions: Mapped[list[Contribution]] = relationship(back_populates="contributor")
    user_account_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("user_accounts.id", ondelete="SET NULL"), index=True
    )
    user_account: Mapped[UserAccount | None] = relationship(back_populates="legacy_contributors")


class ConsentEvidence(Base):
    __tablename__ = "consent_evidence"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    contributor_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("contributors.id", ondelete="RESTRICT"), nullable=False, index=True)
    policy_version: Mapped[str] = mapped_column(String(64), nullable=False)
    purpose: Mapped[str] = mapped_column(String(80), nullable=False)
    granted: Mapped[bool] = mapped_column(Boolean, nullable=False)
    captured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    capture_method: Mapped[str] = mapped_column(String(40), nullable=False)
    evidence_metadata: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class Contribution(Base):
    __tablename__ = "contributions"
    __table_args__ = (
        UniqueConstraint("contributor_id", "client_contribution_id", name="uq_contribution_client_id"),
        Index("ix_contributions_status_created", "status", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    contributor_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("contributors.id", ondelete="RESTRICT"), nullable=False)
    client_contribution_id: Mapped[str] = mapped_column(String(128), nullable=False)
    consent_evidence_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("consent_evidence.id", ondelete="RESTRICT"), nullable=False)
    status: Mapped[ContributionStatus] = mapped_column(
        Enum(ContributionStatus, name="contribution_status", native_enum=False, length=24),
        nullable=False,
        default=ContributionStatus.QUEUED,
    )
    payload: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now())

    contributor: Mapped[Contributor] = relationship(back_populates="contributions")
    audio_assets: Mapped[list[AudioAsset]] = relationship(back_populates="contribution")


class AudioAsset(Base):
    __tablename__ = "audio_assets"
    __table_args__ = (
        UniqueConstraint("contribution_id", "asset_client_id", name="uq_audio_asset_client_id"),
        Index("ix_audio_assets_sha256", "sha256"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    contribution_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("contributions.id", ondelete="RESTRICT"), nullable=False)
    asset_client_id: Mapped[str] = mapped_column(String(128), nullable=False)
    storage_provider: Mapped[str | None] = mapped_column(String(40))
    object_key: Mapped[str | None] = mapped_column(String(512))
    object_version: Mapped[str | None] = mapped_column(String(255))
    expected_size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    verified_size_bytes: Mapped[int | None] = mapped_column(BigInteger)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    verified_sha256: Mapped[str | None] = mapped_column(String(64))
    content_type: Mapped[str] = mapped_column(String(120), nullable=False)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())

    contribution: Mapped[Contribution] = relationship(back_populates="audio_assets")


class SyncReceipt(Base):
    __tablename__ = "sync_receipts"
    __table_args__ = (
        UniqueConstraint("contribution_id", name="uq_sync_receipt_contribution"),
        UniqueConstraint("receipt_token", name="uq_sync_receipt_token"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    contribution_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("contributions.id", ondelete="RESTRICT"), nullable=False)
    receipt_token: Mapped[str] = mapped_column(String(96), nullable=False)
    verified_asset_count: Mapped[int] = mapped_column(BigInteger, nullable=False)
    receipt_payload: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    issued_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class AuditEvent(Base):
    __tablename__ = "audit_events"
    __table_args__ = (Index("ix_audit_events_occurred_at", "occurred_at"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    actor_type: Mapped[str] = mapped_column(String(32), nullable=False)
    actor_id: Mapped[str | None] = mapped_column(String(128))
    action: Mapped[str] = mapped_column(String(100), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(80), nullable=False)
    resource_id: Mapped[str | None] = mapped_column(String(128))
    request_id: Mapped[str | None] = mapped_column(String(64))
    event_metadata: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class AdminRole(str, enum.Enum):
    ADMIN = "admin"
    SUPER_ADMIN = "super_admin"


class AdminUser(Base):
    """Legacy admin-only identity; do not create new accounts in this table."""

    __tablename__ = "admin_users"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    email: Mapped[str] = mapped_column(String(320), unique=True, nullable=False, index=True)
    display_name: Mapped[str] = mapped_column(String(160), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[AdminRole] = mapped_column(
        Enum(AdminRole, name="admin_role", native_enum=False, length=20), nullable=False
    )
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    user_account_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("user_accounts.id", ondelete="SET NULL"), index=True
    )
    user_account: Mapped[UserAccount | None] = relationship(back_populates="legacy_admin_users")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class AdminSession(Base):
    """Legacy admin session retained only for staged migration/rollback."""

    __tablename__ = "admin_sessions"
    __table_args__ = (Index("ix_admin_sessions_user_expiry", "admin_user_id", "expires_at"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    admin_user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("admin_users.id", ondelete="RESTRICT"), nullable=False
    )
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AccountRole(str, enum.Enum):
    VISITOR = "VISITOR"
    CONTRIBUTOR = "CONTRIBUTOR"
    VALIDATOR = "VALIDATOR"
    EXPERT = "EXPERT"
    RESEARCHER = "RESEARCHER"
    MODERATOR = "MODERATOR"
    DATA_STEWARD = "DATA_STEWARD"
    AUDITOR = "AUDITOR"
    ADMIN = "ADMIN"
    SUPER_ADMIN = "SUPER_ADMIN"


class AccountStatus(str, enum.Enum):
    ACTIVE = "ACTIVE"
    SUSPENDED = "SUSPENDED"
    DEACTIVATED = "DEACTIVATED"


class PasswordHashScheme(str, enum.Enum):
    ARGON2ID = "ARGON2ID"
    BCRYPT = "BCRYPT"


class UserAccount(Base):
    """Canonical identity shared by Android, KD Website, and KDA Admin Panel."""

    __tablename__ = "user_accounts"
    __table_args__ = (
        UniqueConstraint("email", name="uq_user_accounts_email"),
        UniqueConstraint("username", name="uq_user_accounts_username"),
        CheckConstraint("contributor_level >= 0", name="ck_user_accounts_contributor_level_nonnegative"),
        CheckConstraint(
            "password_hash_scheme IS NULL OR password_hash_scheme IN ('ARGON2ID', 'BCRYPT')",
            name="ck_user_accounts_password_hash_scheme",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    email: Mapped[str | None] = mapped_column(String(320))
    username: Mapped[str | None] = mapped_column(String(100))
    display_name: Mapped[str | None] = mapped_column(String(160))
    password_hash: Mapped[str | None] = mapped_column(String(255))
    password_hash_scheme: Mapped[PasswordHashScheme | None] = mapped_column(
        Enum(PasswordHashScheme, name="password_hash_scheme", native_enum=False, length=24)
    )
    role: Mapped[AccountRole] = mapped_column(
        Enum(AccountRole, name="account_role", native_enum=False, length=24),
        nullable=False,
        default=AccountRole.CONTRIBUTOR,
    )
    contributor_level: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    status: Mapped[AccountStatus] = mapped_column(
        Enum(AccountStatus, name="account_status", native_enum=False, length=20),
        nullable=False,
        default=AccountStatus.ACTIVE,
    )
    email_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    mfa_secret_encrypted: Mapped[str | None] = mapped_column(String(512))
    mfa_pending_secret_encrypted: Mapped[str | None] = mapped_column(String(512))
    mfa_pending_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    mfa_last_totp_counter: Mapped[int | None] = mapped_column(BigInteger)
    mfa_recovery_code_hashes: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    mfa_failed_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    mfa_locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )

    identity_links: Mapped[list[IdentityProviderLink]] = relationship(back_populates="user_account")
    sessions: Mapped[list[UserSession]] = relationship(back_populates="user_account")
    legacy_contributors: Mapped[list[Contributor]] = relationship(back_populates="user_account")
    legacy_admin_users: Mapped[list[AdminUser]] = relationship(back_populates="user_account")


class IdentityProviderLink(Base):
    """Verified link from a source identity to one canonical account."""

    __tablename__ = "identity_provider_links"
    __table_args__ = (
        UniqueConstraint(
            "provider", "issuer", "provider_subject", name="uq_identity_provider_subject"
        ),
        Index("ix_identity_provider_links_user", "user_account_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("user_accounts.id", ondelete="RESTRICT"), nullable=False
    )
    provider: Mapped[str] = mapped_column(String(40), nullable=False)
    issuer: Mapped[str] = mapped_column(String(255), nullable=False)
    provider_subject: Mapped[str] = mapped_column(String(255), nullable=False)
    linked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    linked_by: Mapped[str | None] = mapped_column(String(128))
    verification_method: Mapped[str] = mapped_column(String(80), nullable=False)
    provenance: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)

    user_account: Mapped[UserAccount] = relationship(back_populates="identity_links")


class UserSession(Base):
    """Shared, revocable session for the canonical KDA identity."""

    __tablename__ = "user_sessions"
    __table_args__ = (
        UniqueConstraint("token_hash", name="uq_user_sessions_token_hash"),
        Index("ix_user_sessions_account_expiry", "user_account_id", "expires_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("user_accounts.id", ondelete="RESTRICT"), nullable=False
    )
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    mfa_authenticated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    auth_strength: Mapped[str] = mapped_column(String(32), nullable=False, default="PASSWORD")

    user_account: Mapped[UserAccount] = relationship(back_populates="sessions")

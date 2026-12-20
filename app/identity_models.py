from __future__ import annotations

import enum
import uuid
from datetime import datetime

from sqlalchemy import Boolean, CheckConstraint, DateTime, Enum, ForeignKey, Index, Integer, String, Uuid, func
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base


class ContributorRole(str, enum.Enum):
    CONTRIBUTOR = "CONTRIBUTOR"
    VALIDATOR = "VALIDATOR"
    RESEARCHER = "RESEARCHER"
    EXPERT = "EXPERT"
    ADMIN = "ADMIN"
    SUPER_ADMIN = "SUPER_ADMIN"


class ContributorAccount(Base):
    """Canonical authorization profile; public signup is always CONTRIBUTOR level zero."""

    __tablename__ = "contributor_accounts"
    __table_args__ = (
        CheckConstraint("contributor_level >= 0", name="ck_contributor_account_level_nonnegative"),
    )

    contributor_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("contributors.id", ondelete="RESTRICT"), primary_key=True
    )
    role: Mapped[ContributorRole] = mapped_column(
        Enum(ContributorRole, name="contributor_role", native_enum=False, length=24),
        nullable=False,
        default=ContributorRole.CONTRIBUTOR,
        server_default=ContributorRole.CONTRIBUTOR.value,
    )
    contributor_level: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    is_suspended: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class ContributorSession(Base):
    __tablename__ = "contributor_sessions"
    __table_args__ = (
        Index("ix_contributor_sessions_account_expiry", "contributor_id", "expires_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    contributor_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("contributors.id", ondelete="RESTRICT"), nullable=False
    )
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

from app.models import (
    AccountRole,
    AccountStatus,
    AdminSession,
    AudioAsset,
    ContributionStatus,
    Contributor,
    IdentityProviderLink,
    PasswordHashScheme,
    SyncReceipt,
    UserAccount,
    UserSession,
)


def test_core_tables_are_registered() -> None:
    assert {
        "contributors",
        "consent_evidence",
        "contributions",
        "audio_assets",
        "sync_receipts",
        "audit_events",
        "admin_users",
        "admin_sessions",
        "user_accounts",
        "identity_provider_links",
        "user_sessions",
    }.issubset(Contributor.metadata.tables)


def test_sync_state_machine_includes_verification_and_conflict() -> None:
    assert ContributionStatus.VERIFYING.value == "VERIFYING"
    assert ContributionStatus.SYNCED.value == "SYNCED"
    assert ContributionStatus.CONFLICT.value == "CONFLICT"


def test_sync_receipt_is_unique_per_contribution() -> None:
    constraints = {constraint.name for constraint in SyncReceipt.__table__.constraints}
    assert "uq_sync_receipt_contribution" in constraints


def test_audio_integrity_fields_exist() -> None:
    columns = AudioAsset.__table__.columns
    assert "expected_size_bytes" in columns
    assert "verified_size_bytes" in columns
    assert "sha256" in columns
    assert "verified_sha256" in columns


def test_admin_session_stores_hash_and_expiry_not_raw_token() -> None:
    columns = AdminSession.__table__.columns
    assert "token_hash" in columns
    assert "expires_at" in columns
    assert "revoked_at" in columns


def test_canonical_account_supports_all_security_roles() -> None:
    assert {role.value for role in AccountRole} == {
        "VISITOR",
        "CONTRIBUTOR",
        "VALIDATOR",
        "EXPERT",
        "RESEARCHER",
        "MODERATOR",
        "DATA_STEWARD",
        "AUDITOR",
        "ADMIN",
        "SUPER_ADMIN",
    }
    assert UserAccount.__table__.c.role.default.arg == AccountRole.CONTRIBUTOR
    assert UserAccount.__table__.c.contributor_level.default.arg == 0
    assert "password_hash_scheme" in UserAccount.__table__.columns
    assert PasswordHashScheme.BCRYPT.value == "BCRYPT"
    assert PasswordHashScheme.ARGON2ID.value == "ARGON2ID"
    assert AccountStatus.ACTIVE.value == "ACTIVE"


def test_identity_provider_subject_is_unique_and_linked_to_one_account() -> None:
    constraints = {constraint.name for constraint in IdentityProviderLink.__table__.constraints}
    assert "uq_identity_provider_subject" in constraints
    assert IdentityProviderLink.__table__.c.user_account_id.foreign_keys


def test_shared_sessions_store_only_token_hash_and_are_revocable() -> None:
    columns = UserSession.__table__.columns
    assert "token_hash" in columns
    assert "expires_at" in columns
    assert "revoked_at" in columns
    assert "user_account_id" in columns


def test_legacy_identity_models_have_nullable_canonical_account_bridges() -> None:
    assert Contributor.__table__.c.user_account_id.nullable
    from app.models import AdminUser
    assert AdminUser.__table__.c.user_account_id.nullable

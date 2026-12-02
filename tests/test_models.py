from app.models import (
    AudioAsset,
    AuditEvent,
    ConsentEvidence,
    Contribution,
    ContributionStatus,
    Contributor,
    SyncReceipt,
)


def test_core_tables_are_registered() -> None:
    assert {
        "contributors",
        "consent_evidence",
        "contributions",
        "audio_assets",
        "sync_receipts",
        "audit_events",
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


def test_admin_identity_and_session_tables_are_registered() -> None:
    tables = Contributor.metadata.tables
    assert "admin_users" in tables
    assert "admin_sessions" in tables


def test_admin_session_stores_hash_and_expiry_not_raw_token() -> None:
    columns = AdminSession.__table__.columns
    assert "token_hash" in columns
    assert "expires_at" in columns
    assert "revoked_at" in columns

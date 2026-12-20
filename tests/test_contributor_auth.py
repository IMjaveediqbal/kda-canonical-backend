from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from app.api.v1.contributor_auth import _session_is_valid


def test_new_contributor_role_is_least_privilege() -> None:
    from app.identity_models import ContributorAccount, ContributorRole

    column = ContributorAccount.__table__.columns["role"]
    assert column.default.arg == ContributorRole.CONTRIBUTOR
    assert column.server_default.arg == ContributorRole.CONTRIBUTOR.value


def test_contributor_level_defaults_to_zero_and_cannot_be_negative() -> None:
    from app.identity_models import ContributorAccount

    assert ContributorAccount.__table__.columns["contributor_level"].default.arg == 0
    constraints = {item.name for item in ContributorAccount.__table__.constraints}
    assert "ck_contributor_account_level_nonnegative" in constraints


def test_contributor_session_stores_only_hash_and_expiry() -> None:
    from app.identity_models import ContributorSession

    columns = ContributorSession.__table__.columns
    assert "token_hash" in columns
    assert "expires_at" in columns
    assert "revoked_at" in columns
    assert "raw_token" not in columns


def test_contributor_session_validation_rejects_expired_revoked_or_suspended() -> None:
    now = datetime.now(timezone.utc)
    account = SimpleNamespace(is_suspended=False)
    valid = SimpleNamespace(revoked_at=None, expires_at=now + timedelta(minutes=5))
    assert _session_is_valid(valid, account)
    assert not _session_is_valid(
        SimpleNamespace(revoked_at=None, expires_at=now - timedelta(seconds=1)), account
    )
    assert not _session_is_valid(
        SimpleNamespace(revoked_at=now, expires_at=now + timedelta(minutes=5)), account
    )
    assert not _session_is_valid(valid, SimpleNamespace(is_suspended=True))
    assert not _session_is_valid(None, account)


def test_contributor_role_vocabulary_is_explicit() -> None:
    from app.identity_models import ContributorRole

    assert {role.value for role in ContributorRole} == {
        "CONTRIBUTOR", "VALIDATOR", "RESEARCHER", "EXPERT", "ADMIN", "SUPER_ADMIN"
    }

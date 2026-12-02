from datetime import datetime, timedelta, timezone

from sqlalchemy import case, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.models import AdminLoginRateLimit

MAX_FAILED_ATTEMPTS = 5
WINDOW_MINUTES = 15
LOCKOUT_MINUTES = 15


def login_is_locked(db: Session, email: str) -> bool:
    record = db.get(AdminLoginRateLimit, email)
    return bool(record and record.locked_until and record.locked_until > datetime.now(timezone.utc))


def record_failed_login(db: Session, email: str) -> None:
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(minutes=WINDOW_MINUTES)
    table = AdminLoginRateLimit.__table__
    statement = insert(table).values(
        email_key=email,
        window_started_at=now,
        failed_attempts=1,
        locked_until=None,
        updated_at=now,
    )
    expired_window = table.c.window_started_at <= cutoff
    next_attempts = case((expired_window, 1), else_=table.c.failed_attempts + 1)
    statement = statement.on_conflict_do_update(
        index_elements=[table.c.email_key],
        set_={
            "window_started_at": case((expired_window, now), else_=table.c.window_started_at),
            "failed_attempts": next_attempts,
            "locked_until": case((expired_window, None), else_=table.c.locked_until),
            "updated_at": now,
        },
    ).returning(table.c.failed_attempts)
    attempts = db.scalar(statement)
    if attempts is not None and attempts >= MAX_FAILED_ATTEMPTS:
        db.execute(
            update(AdminLoginRateLimit)
            .where(AdminLoginRateLimit.email_key == email)
            .values(locked_until=now + timedelta(minutes=LOCKOUT_MINUTES))
        )
    db.commit()


def clear_login_failures(db: Session, email: str) -> None:
    db.query(AdminLoginRateLimit).filter(AdminLoginRateLimit.email_key == email).delete()
    db.commit()

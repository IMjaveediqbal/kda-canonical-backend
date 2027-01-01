"""PostgreSQL fixtures for tests that must run against the real database engine.

Set KDA_TEST_DATABASE_URL to a disposable database whose name contains "test", e.g.

    KDA_TEST_DATABASE_URL=postgresql+psycopg://kda:kda_local_dev_only@localhost:5432/kda_test

Without it, PostgreSQL tests are skipped locally. CI sets KDA_REQUIRE_DATABASE_TESTS=1 so they
fail instead of silently skipping. The schema is created by the real Alembic migrations, not by
metadata.create_all, so tests exercise exactly what production runs. Each test runs inside a
transaction that is rolled back, so tests never see each other's data.
"""

import os
import subprocess
import sys
from collections.abc import Generator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Connection, Engine, create_engine
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from app.db import get_db
from app.main import app

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="session")
def postgres_engine() -> Generator[Engine, None, None]:
    url = os.environ.get("KDA_TEST_DATABASE_URL")
    if not url:
        if os.environ.get("KDA_REQUIRE_DATABASE_TESTS") == "1":
            pytest.fail("KDA_REQUIRE_DATABASE_TESTS=1 but KDA_TEST_DATABASE_URL is not set")
        pytest.skip("Set KDA_TEST_DATABASE_URL to run the PostgreSQL tests")

    database = make_url(url).database or ""
    if "test" not in database:
        pytest.fail(f"Refusing to run tests against database {database!r}: its name must contain 'test'")

    migration = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=ROOT,
        env={**os.environ, "DATABASE_URL": url},
        capture_output=True,
        text=True,
        check=False,  # a failure is reported below with Alembic's own message
    )
    if migration.returncode != 0:
        pytest.fail(f"alembic upgrade head failed:\n{migration.stderr}")
    engine = create_engine(url)
    yield engine
    engine.dispose()


@pytest.fixture()
def db_connection(postgres_engine: Engine) -> Generator[Connection, None, None]:
    connection = postgres_engine.connect()
    transaction = connection.begin()
    try:
        yield connection
    finally:
        transaction.rollback()
        connection.close()


def _session_on(connection: Connection) -> Session:
    # Commits inside the app release a savepoint; the outer transaction is rolled back later.
    return Session(
        bind=connection,
        join_transaction_mode="create_savepoint",
        autoflush=False,
        expire_on_commit=False,
    )


@pytest.fixture()
def db(db_connection: Connection) -> Generator[Session, None, None]:
    session = _session_on(db_connection)
    try:
        yield session
    finally:
        session.close()


@pytest.fixture()
def api(db_connection: Connection) -> Generator[TestClient, None, None]:
    """A client whose requests each get their own session, as in production."""

    def request_session() -> Generator[Session, None, None]:
        session = _session_on(db_connection)
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = request_session
    try:
        with TestClient(app) as client:
            yield client
    finally:
        app.dependency_overrides.pop(get_db, None)

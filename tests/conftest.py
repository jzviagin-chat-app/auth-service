"""Shared test fixtures (like jest's setup files)."""

import asyncio
import os
import subprocess
import sys
from collections.abc import AsyncIterator, Iterator

import asyncpg
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from dotenv import load_dotenv
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

from auth_service.config import get_settings
from auth_service.services.keys import SigningKeys

load_dotenv()  # local .env may set TEST_DATABASE_URL (real environment variables win)

# A database the tests may wipe: NEVER the one you develop against.
TEST_DATABASE_URL = os.environ.get("TEST_DATABASE_URL")
needs_db = pytest.mark.skipif(
    not TEST_DATABASE_URL, reason="TEST_DATABASE_URL not set (see README, 'Everyday commands')"
)
# Same for Redis: a db number the tests may wipe (15 locally and in CI).
TEST_REDIS_URL = os.environ.get("TEST_REDIS_URL")
needs_redis = pytest.mark.skipif(
    not TEST_REDIS_URL, reason="TEST_REDIS_URL not set (see README, 'Everyday commands')"
)

# Settings the app requires (config.py), for test runs without a .env (CI). Plain test-only values;
# the fixtures below point the Redis ones at the test db. Set before auth_service.main is imported
# anywhere (it builds the app at import), which is why this file imports it only inside fixtures.
_TEST_REDIS = TEST_REDIS_URL or "redis://localhost:6379/15"
os.environ.setdefault("REDIS_URL", _TEST_REDIS)
os.environ.setdefault("SHARED_REDIS_URL", _TEST_REDIS)
os.environ.setdefault("INTERNAL_API_TOKENS", '["test-only-internal-token"]')

# The test database only: Postgres ends any session left idle inside a transaction for 5 s (a
# connection abandoned mid-transaction would otherwise hold its locks, and the next fixture's
# TRUNCATE would wait forever). Applies to every new connection to that database.
_IDLE_TIMEOUT_SQL = """
DO $$ BEGIN
  EXECUTE format('ALTER DATABASE %I SET idle_in_transaction_session_timeout = %L',
                 current_database(), '5s');
END $$
"""


@pytest.fixture(scope="session", autouse=True)
def test_database_idle_timeout() -> None:
    if not TEST_DATABASE_URL:
        return

    async def apply() -> None:
        conn = await asyncpg.connect(TEST_DATABASE_URL)
        try:
            await conn.execute(_IDLE_TIMEOUT_SQL)
        finally:
            await conn.close()

    asyncio.run(apply())


@pytest.fixture(autouse=True)
def no_background_loops(monkeypatch: pytest.MonkeyPatch) -> None:
    """The test apps don't start the cleanup / resync loops: a loop running beside a test can
    touch its rows (or be stopped mid-query at teardown). Tests call the rounds directly
    (cleanup functions, RevokedDevices.resync, DeviceListCacheWriter.rewrite_dirty)."""
    from auth_service import main

    monkeypatch.setattr(main, "start_background_loops", lambda app, settings: [])


def alembic(*args: str) -> str:
    """Run the alembic CLI exactly like the cluster does, against the test database."""
    env = {**os.environ, "DATABASE_URL": TEST_DATABASE_URL or ""}
    result = subprocess.run(  # noqa: S603 (fixed command, test only)
        [sys.executable, "-m", "alembic", *args],  # the alembic installed in this .venv
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    return result.stdout + result.stderr


@pytest.fixture
def prod_settings(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Settings as in production, whatever the local .env says."""
    monkeypatch.setenv("ENVIRONMENT", "prod")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
async def client(prod_settings: None) -> AsyncIterator[AsyncClient]:
    """An HTTP client that calls the app in-process (no server, no network)."""
    from auth_service.main import create_app

    app = create_app()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c


# ---- the app against the test database (login, register, refresh tests) ----
# A test module that defines its own `app` / `migrated` fixture uses that one instead.

PEPPER = "test-pepper"


async def outside_the_app(sql: str, *args: object) -> None:
    """Run SQL on its own connection, not the app's engine: like an operator in psql. The app's
    check on device writes (db/device_writes.py) doesn't see it, so tests use it to set up states
    (an old revocation, a wiped table) that the app itself must never produce that way."""
    conn = await asyncpg.connect(TEST_DATABASE_URL)
    try:
        await conn.execute(sql, *args)
    finally:
        await conn.close()


@pytest.fixture(scope="module")
def migrated() -> None:
    alembic("upgrade", "head")


@pytest.fixture
async def app(migrated: None, monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[FastAPI]:
    from auth_service.main import create_app

    env = {
        "ENVIRONMENT": "prod",
        "DATABASE_URL": TEST_DATABASE_URL or "",
        "OTP_PEPPER": PEPPER,
        # auth's own db and the shared one are the same test db here (flushed below).
        "REDIS_URL": _TEST_REDIS,
        "SHARED_REDIS_URL": _TEST_REDIS,
        # Production uses 0.2 s; a loaded test machine can stall longer on a test app's first
        # Redis call (connect + handshake). Tests of the timeout set their own value.
        "DEVICE_LIST_WRITE_TIMEOUT_SECONDS": "2",
    }
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    get_settings.cache_clear()
    app = create_app()
    async with app.router.lifespan_context(app):
        await outside_the_app(
            "TRUNCATE users, devices, refresh_tokens, otp_challenges, sms_daily_usage,"
            " device_cache_dirty"
        )
        if TEST_REDIS_URL:
            await app.state.redis.flushdb()
        app.state.keys = SigningKeys(Ed25519PrivateKey.generate())
        yield app
    get_settings.cache_clear()

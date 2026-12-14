"""Required settings (config.py): auth refuses to start without REDIS_URL, SHARED_REDIS_URL and
INTERNAL_API_TOKENS, with a message that names them and never shows a value. Migrations need
none of them (the `migrate` init container)."""

import os
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

from auth_service.config import MigrationSettings, MissingSettings, get_settings
from tests.conftest import TEST_DATABASE_URL, needs_db

REQUIRED = ("REDIS_URL", "SHARED_REDIS_URL", "INTERNAL_API_TOKENS")
ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def no_dotenv(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[None]:
    """Settings read only from the environment: run where there is no .env file."""
    monkeypatch.chdir(tmp_path)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.mark.usefixtures("no_dotenv")
def test_missing_required_settings_stop_the_app(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in REQUIRED:
        monkeypatch.delenv(name, raising=False)
    with pytest.raises(MissingSettings) as e:
        get_settings()
    for name in REQUIRED:
        assert name in str(e.value)


@pytest.mark.usefixtures("no_dotenv")
def test_an_empty_token_list_is_refused_without_showing_values(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("INTERNAL_API_TOKENS", '["a-secret-token-value", ""]')
    with pytest.raises(MissingSettings, match="INTERNAL_API_TOKENS") as e:
        get_settings()
    assert "a-secret-token-value" not in str(e.value)
    assert e.value.__cause__ is None and e.value.__suppress_context__  # no Pydantic dump
    monkeypatch.setenv("INTERNAL_API_TOKENS", "[]")
    get_settings.cache_clear()
    with pytest.raises(MissingSettings, match="INTERNAL_API_TOKENS"):
        get_settings()


@pytest.mark.usefixtures("no_dotenv")
@pytest.mark.parametrize("name", ["REDIS_URL", "SHARED_REDIS_URL"])
@pytest.mark.parametrize("bad", ["", "localhost:6379", "http://redis:6379/1"])
def test_redis_urls_must_be_redis_urls(
    monkeypatch: pytest.MonkeyPatch, name: str, bad: str
) -> None:
    monkeypatch.setenv(name, bad)
    with pytest.raises(MissingSettings, match=name) as e:
        get_settings()
    if bad:
        assert bad not in str(e.value)


@pytest.mark.usefixtures("no_dotenv")
@pytest.mark.parametrize("bad", ["not-json-secret-value", '{"a": "secret-in-object"}', "[1"])
def test_malformed_internal_tokens_stop_the_app_without_showing_them(
    monkeypatch: pytest.MonkeyPatch, bad: str
) -> None:
    monkeypatch.setenv("INTERNAL_API_TOKENS", bad)
    with pytest.raises(MissingSettings, match="INTERNAL_API_TOKENS") as e:
        get_settings()
    assert "secret" not in str(e.value)
    assert e.value.__cause__ is None and e.value.__suppress_context__


@pytest.mark.usefixtures("no_dotenv")
def test_with_the_required_settings_it_starts(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("REDIS_URL", "redis://localhost:6379/1")
    monkeypatch.setenv("SHARED_REDIS_URL", "redis://localhost:6379/2")
    monkeypatch.setenv("INTERNAL_API_TOKENS", '["t"]')
    monkeypatch.delenv("DEVICE_LIST_WRITE_TIMEOUT_SECONDS", raising=False)
    settings = get_settings()
    assert settings.device_list_write_timeout_seconds == 0.2  # the production default


@pytest.mark.usefixtures("no_dotenv")
def test_migration_settings_need_only_the_database(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in REQUIRED:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("DATABASE_URL", "postgresql://u:p@db:5432/auth")
    assert MigrationSettings().database_url == "postgresql://u:p@db:5432/auth"


@needs_db
def test_alembic_runs_without_the_app_settings(tmp_path: Path) -> None:
    """Like the `migrate` init container: DATABASE_URL only, no .env next to it."""
    env = {k: v for k, v in os.environ.items() if k not in REQUIRED}
    env["DATABASE_URL"] = TEST_DATABASE_URL or ""
    result = subprocess.run(  # noqa: S603 (fixed command, test only)
        [sys.executable, "-m", "alembic", "-c", str(ROOT / "alembic.ini"), "current"],
        env=env,
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr

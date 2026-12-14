"""Stopping the background loops (core/background.py): a loop finishes the round it is in and
returns; asleep, it wakes at once; still busy after the timeout, it is cancelled."""

import asyncio
import time
from collections.abc import AsyncIterator
from datetime import timedelta

import pytest
from fastapi import FastAPI
from prometheus_client import REGISTRY

from auth_service.config import get_settings
from auth_service.core.background import sleep_unless_stopped, stop_loops

# Bound at import, before the autouse fixture (conftest.no_background_loops) replaces it.
from auth_service.main import start_background_loops as real_start_background_loops
from auth_service.services.cleanup import Retention, cleanup_loop
from auth_service.services.revocation import resync_loop
from tests.conftest import PEPPER, TEST_DATABASE_URL, TEST_REDIS_URL, needs_db, needs_redis


async def test_sleep_wakes_up_when_stopped() -> None:
    stop = asyncio.Event()
    start = time.monotonic()
    asyncio.get_running_loop().call_later(0.1, stop.set)
    await sleep_unless_stopped(stop, 60)
    assert time.monotonic() - start < 1


async def test_a_round_in_progress_is_finished_not_cancelled() -> None:
    stop = asyncio.Event()
    rounds: list[str] = []

    async def loop() -> None:
        while not stop.is_set():
            rounds.append("started")
            await asyncio.sleep(0.3)  # a round in progress (a query, a Redis call)
            rounds.append("finished")
            await sleep_unless_stopped(stop, 3600)

    task = asyncio.create_task(loop())
    await asyncio.sleep(0.1)
    await stop_loops([task], stop, timeout_seconds=5)
    assert rounds == ["started", "finished"]
    assert not task.cancelled()


async def test_a_loop_still_busy_after_the_timeout_is_cancelled() -> None:
    stop = asyncio.Event()

    async def stuck() -> None:
        await asyncio.sleep(3600)  # ignores the flag

    task = asyncio.create_task(stuck())
    start = time.monotonic()
    await stop_loops([task], stop, timeout_seconds=0.2)
    assert task.cancelled()
    assert time.monotonic() - start < 1


@needs_db
@needs_redis
async def test_the_real_loops_stop_after_their_round(app: FastAPI) -> None:
    stop = asyncio.Event()
    tasks = [
        asyncio.create_task(
            cleanup_loop(
                app.state.db,
                Retention(timedelta(hours=24), timedelta(days=30), timedelta(days=7), 3600),
                stop,
            )
        ),
        asyncio.create_task(
            resync_loop(
                app.state.db, app.state.revoked, app.state.device_list_cache_writer, 3600, stop
            )
        ),
    ]
    await asyncio.sleep(0.3)  # both are asleep after their first round
    start = time.monotonic()
    await stop_loops(tasks, stop)
    assert time.monotonic() - start < 1
    assert not any(t.cancelled() for t in tasks)


@pytest.fixture
async def app_with_loops(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[FastAPI]:
    """The app with its real loops (the other tests' apps run without them)."""
    from auth_service import main

    for name, value in {
        "ENVIRONMENT": "prod",
        "DATABASE_URL": TEST_DATABASE_URL or "",
        "OTP_PEPPER": PEPPER,
        "REDIS_URL": TEST_REDIS_URL or "",
        "SHARED_REDIS_URL": TEST_REDIS_URL or "",
    }.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(main, "start_background_loops", real_start_background_loops)
    get_settings.cache_clear()
    yield main.create_app()
    get_settings.cache_clear()


@needs_db
@needs_redis
async def test_lifespan_starts_and_stops_the_loops(app_with_loops: FastAPI) -> None:
    app = app_with_loops
    rounds = REGISTRY.get_sample_value("auth_job_runs_total", {"job": "cleanup", "result": "ok"})
    async with app.router.lifespan_context(app):
        await asyncio.sleep(0.3)
        after = REGISTRY.get_sample_value("auth_job_runs_total", {"job": "cleanup", "result": "ok"})
        assert (after or 0) == (rounds or 0) + 1  # the first round ran at startup
        assert not app.state.stop_loops.is_set()
        start = time.monotonic()
    assert app.state.stop_loops.is_set()
    assert time.monotonic() - start < 2  # stopped at once, not after the 5 s timeout

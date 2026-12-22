"""Device lists for chat-service (services/device_lists.py), GET /internal/users/{id}/devices
(api/internal.py) and the sign-out push to the gateway (services/gateway_channel.py).
Real Postgres + Redis, except the pure helpers at the top."""

import asyncio
import json
import logging
import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime
from typing import Any

import pytest
from fastapi import FastAPI
from prometheus_client import REGISTRY
from pydantic import ValidationError
from redis.exceptions import ConnectionError as RedisConnectionError
from sqlalchemy import delete, update

from auth_service.api.internal import PerSecondLimit
from auth_service.config import Settings, get_settings
from auth_service.db import repos
from auth_service.db.models import Device, DeviceCacheDirty, User
from auth_service.services.device_lists import (
    BREAKER_RECOVERY_SECONDS,
    KEY_TTL_SECONDS,
    device_change,
    device_list_key,
    device_list_value,
)
from auth_service.services.gateway_channel import channel, close_device_message, conn_key
from tests.conftest import needs_db, needs_redis
from tests.test_devices import add_linked_device, call
from tests.test_otp_verify import add_code, http, ids, register, rows, verify
from tests.test_refresh import logged_in, refresh

OLD_TOKEN = "old-internal-token-0123456789"  # noqa: S105 (test values)
NEW_TOKEN = "new-internal-token-9876543210"  # noqa: S105


def value(name: str, **labels: str) -> float:
    return REGISTRY.get_sample_value(name, labels) or 0.0


# ---- pure helpers (no database) ----


def test_lock_key_is_a_namespace_and_the_random_end_of_the_uuid() -> None:
    user_id = uuid.UUID("0193a2b4-0000-7000-8000-0000fffffffe")
    classid, objid = repos.user_devices_lock_key(user_id)
    assert classid == repos.USER_DEVICES_LOCK_CLASS
    assert objid == -2  # 0xfffffffe as a signed 32-bit int (Postgres' int4)
    for _ in range(100):
        _, objid = repos.user_devices_lock_key(uuid.uuid7())
        assert -(2**31) <= objid < 2**31


def test_key_and_value_formats() -> None:
    a, b = uuid.uuid7(), uuid.uuid7()
    assert device_list_key(a) == f"devices:{a}"
    assert device_list_value([a, b]) == f'["{a}","{b}"]'  # compact JSON
    assert device_list_value([]) == "[]"


def test_gateway_channel_contract() -> None:
    device_id = uuid.uuid7()
    assert conn_key(device_id) == f"conn:{device_id}"
    assert channel("gw-7") == "gateway:gw-7"
    assert close_device_message(device_id) == (
        f'{{"type":"close_device","device_id":"{device_id}"}}'
    )


def test_per_second_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    now = [100.2]
    monkeypatch.setattr("auth_service.api.internal.time.monotonic", lambda: now[0])
    limit = PerSecondLimit(3)
    assert [limit.allow() for _ in range(4)] == [True, True, True, False]
    now[0] = 100.9
    assert not limit.allow()  # same second
    now[0] = 101.0
    assert limit.allow()  # a new second


def test_internal_tokens_setting(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("INTERNAL_API_TOKENS", json.dumps([OLD_TOKEN, NEW_TOKEN]))
    tokens = Settings().internal_api_tokens
    assert [t.get_secret_value() for t in tokens] == [OLD_TOKEN, NEW_TOKEN]
    assert OLD_TOKEN not in repr(tokens)  # SecretStr: never printed by accident
    monkeypatch.setenv("INTERNAL_API_TOKENS", json.dumps([OLD_TOKEN, ""]))
    with pytest.raises(ValidationError, match="must not be empty"):
        Settings()


# ---- against Postgres + Redis ----


async def cached(app: FastAPI, user_id: str) -> list[str] | None:
    raw = await app.state.device_list_cache_writer.redis.get(device_list_key(uuid.UUID(user_id)))
    return None if raw is None else json.loads(raw)


async def new_user(app: FastAPI, phone: str = "+972501112299") -> uuid.UUID:
    """A user with no devices (inserted directly)."""
    async with app.state.db.session() as s:
        user = await repos.insert_user(s, phone_e164=phone, display_name="N")
        await s.commit()
        return user.id


async def dirty_users(app: FastAPI) -> list[str]:
    return [str(r.user_id) for r in await rows(app, DeviceCacheDirty)]


@pytest.fixture
def broken_set(app: FastAPI, monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """The shared Redis refuses device-list writes; returns the call count."""
    calls = [0]

    async def broken(*args: Any, **kwargs: Any) -> None:
        calls[0] += 1
        raise RedisConnectionError("down")

    monkeypatch.setattr(app.state.device_list_cache_writer.redis, "set", broken)
    return calls


@pytest.fixture
def logs(caplog: pytest.LogCaptureFixture) -> Iterator[pytest.LogCaptureFixture]:
    root = logging.getLogger()
    root.addHandler(caplog.handler)  # create_app() replaced the root handlers
    yield caplog
    root.removeHandler(caplog.handler)


@needs_db
@needs_redis
class TestWrittenAfterEveryChange:
    async def test_register(self, app: FastAPI) -> None:
        before = value("auth_device_list_writes_total", trigger="change", result="ok")
        await add_code(app)
        _, body = await verify(app)
        status, body = await register(app, body["registration_token"])
        assert status == 201
        user_id, device_id = ids(app, body)
        assert await cached(app, user_id) == [device_id]
        ttl = await app.state.device_list_cache_writer.redis.ttl(
            device_list_key(uuid.UUID(user_id))
        )
        assert KEY_TTL_SECONDS - 5 < ttl <= KEY_TTL_SECONDS
        assert await dirty_users(app) == []
        assert value("auth_device_list_writes_total", trigger="change", result="ok") == before + 1

    async def test_new_sms_login_lists_only_the_new_phone(self, app: FastAPI) -> None:
        first = await logged_in(app)
        user_id, _ = ids(app, first)
        await add_code(app, "654321")
        _, second = await verify(app, "654321")
        assert await cached(app, user_id) == [ids(app, second)[1]]
        assert await dirty_users(app) == []

    async def test_linked_devices_are_listed_oldest_first(
        self, app: FastAPI, tokens_set: None
    ) -> None:
        body = await logged_in(app)
        user_id, primary = ids(app, body)
        linked, _ = await add_linked_device(app, user_id)  # by hand (QR linking is step 10)
        status, out = await internal_get(app, user_id)
        assert (status, out["device_ids"]) == (200, [primary, linked])

    async def test_logout(self, app: FastAPI) -> None:
        body = await logged_in(app)
        user_id, _ = ids(app, body)
        assert (await call(app, "POST", "/auth/logout", body["access_token"]))[0] == 204
        assert await cached(app, user_id) == []
        assert await dirty_users(app) == []

    async def test_logout_of_a_signed_out_device_changes_nothing(self, app: FastAPI) -> None:
        body = await logged_in(app)
        user_id, _ = ids(app, body)
        await call(app, "POST", "/auth/logout", body["access_token"])
        await app.state.device_list_cache_writer.redis.delete(device_list_key(uuid.UUID(user_id)))
        assert (await call(app, "POST", "/auth/logout", body["access_token"]))[0] == 204
        assert await cached(app, user_id) is None  # not rewritten: nothing changed
        assert await dirty_users(app) == []

    async def test_primary_removes_a_linked_device(self, app: FastAPI) -> None:
        body = await logged_in(app)
        user_id, primary = ids(app, body)
        linked, _ = await add_linked_device(app, user_id)
        path = f"/auth/devices/{linked}"
        assert (await call(app, "DELETE", path, body["access_token"]))[0] == 204
        assert await cached(app, user_id) == [primary]

    async def test_refresh_reuse(self, app: FastAPI) -> None:
        body = await logged_in(app)
        user_id, _ = ids(app, body)
        a = body["refresh_token"]
        b = (await refresh(app, a))[1]["refresh_token"]
        await refresh(app, b)
        assert (await refresh(app, a))[0] == 401  # reuse: the device is signed out
        assert await cached(app, user_id) == []

    async def test_a_normal_refresh_writes_nothing(self, app: FastAPI) -> None:
        body = await logged_in(app)
        user_id, _ = ids(app, body)
        await app.state.device_list_cache_writer.redis.delete(device_list_key(uuid.UUID(user_id)))
        assert (await refresh(app, body["refresh_token"]))[0] == 200
        assert await cached(app, user_id) is None
        assert await dirty_users(app) == []

    async def test_blocked_users_devices_are_still_listed(
        self, app: FastAPI, tokens_set: None
    ) -> None:
        body = await logged_in(app)
        user_id, device_id = ids(app, body)
        async with app.state.db.session() as s:
            await s.execute(update(User).values(status="blocked"))
            await s.commit()
        assert (await internal_get(app, user_id))[1]["device_ids"] == [device_id]


@needs_db
@needs_redis
class TestRedisFailures:
    async def test_change_succeeds_and_the_loop_writes_it_later(
        self, app: FastAPI, broken_set: list[int], logs: pytest.LogCaptureFixture
    ) -> None:
        errors = value("auth_device_list_writes_total", trigger="change", result="error")
        body = await logged_in(app)
        user_id, _ = ids(app, body)
        assert (await call(app, "POST", "/auth/logout", body["access_token"]))[0] == 204
        assert broken_set[0] == 2  # login and logout both tried
        assert await dirty_users(app) == [user_id]  # kept for the loop
        assert "device list not written to redis; the loop will" in logs.text
        assert value("auth_device_list_writes_total", trigger="change", result="error") == (
            errors + 2
        )

        del (
            app.state.device_list_cache_writer.redis.set
        )  # Redis is back (removes the instance patch)
        loop_ok = value("auth_device_list_writes_total", trigger="loop", result="ok")
        assert await app.state.device_list_cache_writer.rewrite_dirty(app.state.db) == 1
        assert await cached(app, user_id) == []
        assert await dirty_users(app) == []
        assert value("auth_device_list_writes_total", trigger="loop", result="ok") == loop_ok + 1

    async def test_a_slow_redis_is_given_up_on_quickly(
        self, app: FastAPI, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        async def hanging(*args: Any, **kwargs: Any) -> None:
            await asyncio.sleep(10)

        monkeypatch.setattr(app.state.device_list_cache_writer.redis, "set", hanging)
        app.state.device_list_cache_writer.write_timeout_seconds = 0.2
        body = await asyncio.wait_for(logged_in(app), timeout=3)
        assert await dirty_users(app) == [ids(app, body)[0]]

    async def test_the_loop_stops_at_the_first_failure(
        self, app: FastAPI, broken_set: list[int]
    ) -> None:
        await logged_in(app)
        async with app.state.db.session() as s:
            other = await repos.insert_user(s, phone_e164="+972501112233", display_name="B")
            await repos.mark_device_cache_dirty(s, other.id)
            await s.commit()
        assert len(await dirty_users(app)) == 2
        broken_set[0] = 0
        assert await app.state.device_list_cache_writer.rewrite_dirty(app.state.db) == 0
        assert broken_set[0] == 1  # Redis is down: no point waiting for each user's timeout
        assert len(await dirty_users(app)) == 2

    async def test_a_deleted_user_leaves_no_dirty_row(
        self, app: FastAPI, broken_set: list[int]
    ) -> None:
        # Deleting a user (only allowed inside device_change: it deletes their devices too).
        user_id, _ = ids(app, await logged_in(app))
        assert len(await dirty_users(app)) == 1
        uid = uuid.UUID(user_id)
        async with (
            app.state.db.session() as s,
            device_change(s, app.state.device_list_cache_writer, uid),
        ):
            await s.execute(delete(User).where(User.id == uid))
        assert await dirty_users(app) == []  # cascaded away, and none added for a gone user


@needs_db
@needs_redis
class TestNoKeyForAMissingUser:
    """devices:<id> is never written for a user that doesn't exist, by any trigger: a key (even
    []) reads as "this user exists" to chat-service."""

    async def test_a_user_deleted_inside_device_change_loses_the_key(self, app: FastAPI) -> None:
        user_id, device_id = ids(app, await logged_in(app))
        assert await cached(app, user_id) == [device_id]
        uid = uuid.UUID(user_id)
        async with (
            app.state.db.session() as s,
            device_change(s, app.state.device_list_cache_writer, uid),
        ):
            await s.execute(delete(User).where(User.id == uid))
        assert await cached(app, user_id) is None  # deleted, not []

    async def test_the_loop_writes_no_key_for_a_user_gone_meanwhile(
        self, app: FastAPI, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # The loop reads the dirty users, then one is deleted before its turn (the FK cascade
        # removes its dirty row, but the loop already has the id).
        user_id, _ = ids(app, await logged_in(app))
        gone = uuid.uuid7()
        await app.state.device_list_cache_writer.redis.set(device_list_key(gone), "[]")

        async def stale_dirty_list(session: Any, limit: int) -> list[uuid.UUID]:
            return [gone, uuid.UUID(user_id)]

        monkeypatch.setattr(repos, "device_cache_dirty_users", stale_dirty_list)
        assert await app.state.device_list_cache_writer.rewrite_dirty(app.state.db) == 2
        assert await cached(app, str(gone)) is None
        assert await cached(app, user_id) is not None

    async def test_the_write_step_reports_no_user(self, app: FastAPI) -> None:
        async with app.state.db.session() as s:
            result = await app.state.device_list_cache_writer.write(s, uuid.uuid7(), "loop")
        assert result == (None, True)


@needs_db
@needs_redis
async def test_the_write_step_waits_for_a_change_in_progress(app: FastAPI) -> None:
    """A change holds the user's lock until it commits; a write meanwhile waits, then reads the
    committed list (so the last write always has the newest list)."""
    body = await logged_in(app)
    user_id, device_id = ids(app, body)
    uid, did = uuid.UUID(user_id), uuid.UUID(device_id)
    writer = app.state.device_list_cache_writer
    async with app.state.db.session() as change, device_change(change, writer, uid):

        async def write() -> list[uuid.UUID]:
            async with app.state.db.session() as s:
                found, _ = await writer.write(s, uid, "loop")
                return found

        writing = asyncio.create_task(write())
        await asyncio.sleep(0.3)
        assert not writing.done()  # waiting for the lock
        await change.execute(
            update(Device).where(Device.id == did).values(revoked_at=datetime.now(UTC))
        )
    assert await asyncio.wait_for(writing, timeout=3) == []
    assert await cached(app, user_id) == []
    assert await dirty_users(app) == []


@needs_db
@needs_redis
async def test_a_refresh_waits_for_the_users_lock(app: FastAPI) -> None:
    """One lock rule: a refresh takes the user's lock first (no device row lock any more), so it
    waits for a change of that user in progress, then sees what the change committed."""
    body = await logged_in(app)
    user_id, device_id = ids(app, body)
    writer = app.state.device_list_cache_writer
    async with (
        app.state.db.session() as change,
        device_change(change, writer, uuid.UUID(user_id)),
    ):
        refreshing = asyncio.create_task(refresh(app, body["refresh_token"]))
        await asyncio.sleep(0.3)
        assert not refreshing.done()  # waiting for the lock
        await change.execute(
            update(Device)
            .where(Device.id == uuid.UUID(device_id))
            .values(revoked_at=datetime.now(UTC))
        )
    status, out = await asyncio.wait_for(refreshing, timeout=3)
    assert (status, out["error"]) == (401, "invalid_refresh_token")  # saw the sign-out


def test_refresh_no_longer_locks_device_rows() -> None:
    assert not hasattr(repos, "lock_device")


# ---- the circuit breaker around the device-list SET ----


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """The breaker's clock (circuitbreaker uses time.monotonic), moved by hand."""
    now = [1000.0]
    monkeypatch.setattr("circuitbreaker.monotonic", lambda: now[0])
    return now


@needs_db
@needs_redis
class TestCircuitBreaker:
    async def test_opens_after_3_failures_then_skips_redis(
        self, app: FastAPI, broken_set: list[int], clock: list[float]
    ) -> None:
        writer = app.state.device_list_cache_writer
        uid = await new_user(app)
        for _ in range(3):
            async with app.state.db.session() as s:
                assert (await writer.write(s, uid, "loop")).written is False
        assert broken_set[0] == 3
        assert writer.breaker.opened

        skipped = value("auth_device_list_writes_total", trigger="change", result="skipped")
        body = await logged_in(app)  # a change while open: still succeeds
        user_id, _ = ids(app, body)
        assert broken_set[0] == 3  # Redis wasn't touched
        assert await dirty_users(app) == [user_id]  # kept for the loop
        assert value("auth_device_list_writes_total", trigger="change", result="skipped") == (
            skipped + 1
        )

    async def test_endpoint_answers_from_postgres_while_open(
        self, app: FastAPI, broken_set: list[int], clock: list[float], tokens_set: None
    ) -> None:
        body = await logged_in(app)
        user_id, device_id = ids(app, body)
        for _ in range(3):
            async with app.state.db.session() as s:
                await app.state.device_list_cache_writer.write(s, uuid.UUID(user_id), "loop")
        calls = broken_set[0]
        assert await internal_get(app, user_id) == (200, {"device_ids": [device_id]})
        assert broken_set[0] == calls

    async def test_closes_after_the_recovery_time_on_a_success(
        self, app: FastAPI, monkeypatch: pytest.MonkeyPatch, clock: list[float]
    ) -> None:
        writer = app.state.device_list_cache_writer
        real_set = writer.redis.set
        calls = [0]

        async def broken(*args: Any, **kwargs: Any) -> None:
            calls[0] += 1
            raise RedisConnectionError("down")

        monkeypatch.setattr(writer.redis, "set", broken)
        uid = await new_user(app)
        for _ in range(3):
            async with app.state.db.session() as s:
                await writer.write(s, uid, "loop")
        assert writer.breaker.opened

        clock[0] += BREAKER_RECOVERY_SECONDS - 0.5
        async with app.state.db.session() as s:
            await writer.write(s, uid, "loop")
        assert calls[0] == 3  # still open: skipped

        clock[0] += 1  # past the recovery time: the next call is a trial
        monkeypatch.setattr(writer.redis, "set", real_set)  # Redis is back
        async with app.state.db.session() as s:
            assert (await writer.write(s, uid, "loop")).written is True
        assert writer.breaker.closed
        assert await cached(app, str(uid)) == []

    async def test_a_failed_trial_opens_it_again(
        self, app: FastAPI, broken_set: list[int], clock: list[float]
    ) -> None:
        writer = app.state.device_list_cache_writer
        uid = await new_user(app)
        for _ in range(3):
            async with app.state.db.session() as s:
                await writer.write(s, uid, "loop")
        clock[0] += BREAKER_RECOVERY_SECONDS + 1
        async with app.state.db.session() as s:
            await writer.write(s, uid, "loop")  # the trial fails
        assert broken_set[0] == 4
        assert writer.breaker.opened

    async def test_a_missing_users_delete_goes_through_the_breaker(
        self, app: FastAPI, monkeypatch: pytest.MonkeyPatch, clock: list[float]
    ) -> None:
        writer = app.state.device_list_cache_writer
        calls = [0]

        async def broken(*args: Any, **kwargs: Any) -> None:
            calls[0] += 1
            raise RedisConnectionError("down")

        monkeypatch.setattr(writer.redis, "delete", broken)
        errors = value("auth_device_list_writes_total", trigger="loop", result="error")
        for _ in range(3):
            async with app.state.db.session() as s:
                assert await writer.write(s, uuid.uuid7(), "loop") == (None, False)
        assert value("auth_device_list_writes_total", trigger="loop", result="error") == (
            errors + 3
        )
        assert writer.breaker.opened
        async with app.state.db.session() as s:
            assert await writer.write(s, uuid.uuid7(), "loop") == (None, False)
        assert calls[0] == 3  # open: Redis wasn't touched

    async def test_each_app_has_its_own_breaker(self, app: FastAPI) -> None:
        from auth_service.services.device_lists import DeviceListCacheWriter

        other = DeviceListCacheWriter(app.state.device_list_cache_writer.redis, 0.2)
        assert other.breaker is not app.state.device_list_cache_writer.breaker


# ---- GET /internal/users/{user_id}/devices ----


@pytest.fixture
def tokens_set(app: FastAPI, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("INTERNAL_API_TOKENS", json.dumps([OLD_TOKEN, NEW_TOKEN]))
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


async def internal_get(
    app: FastAPI, user_id: str, token: str | None = NEW_TOKEN
) -> tuple[int, Any]:
    headers = {"X-Internal-Token": token} if token is not None else {}
    async with http(app) as c:
        r = await c.get(f"/internal/users/{user_id}/devices", headers=headers)
    return r.status_code, r.json()


@needs_db
@needs_redis
@pytest.mark.usefixtures("tokens_set")
class TestInternalEndpoint:
    async def test_lists_and_writes_the_key(self, app: FastAPI) -> None:
        body = await logged_in(app)
        user_id, device_id = ids(app, body)
        await app.state.device_list_cache_writer.redis.delete(device_list_key(uuid.UUID(user_id)))
        before = value("auth_device_list_writes_total", trigger="endpoint", result="ok")
        assert await internal_get(app, user_id) == (200, {"device_ids": [device_id]})
        assert await cached(app, user_id) == [device_id]
        assert value("auth_device_list_writes_total", trigger="endpoint", result="ok") == (
            before + 1
        )

    async def test_both_tokens_work_during_a_rotation(self, app: FastAPI) -> None:
        user_id = str(uuid.uuid7())  # unknown: 404 (not 401) shows the token was accepted
        assert (await internal_get(app, user_id, OLD_TOKEN))[0] == 404
        assert (await internal_get(app, user_id, NEW_TOKEN))[0] == 404

    async def test_unknown_user_is_404_and_writes_no_key(self, app: FastAPI) -> None:
        user_id = str(uuid.uuid7())
        status, err = await internal_get(app, user_id)
        assert (status, err["error"]) == (404, "unknown_user")
        assert err["message"]
        assert await cached(app, user_id) is None

    async def test_a_stale_key_of_an_unknown_user_is_deleted(self, app: FastAPI) -> None:
        user_id = str(uuid.uuid7())
        await app.state.device_list_cache_writer.redis.set(
            device_list_key(uuid.UUID(user_id)), '["0193a2b4-0000-7000-8000-000000000001"]'
        )
        assert (await internal_get(app, user_id))[0] == 404
        assert await cached(app, user_id) is None

    async def test_a_user_with_no_active_devices_is_an_empty_list(self, app: FastAPI) -> None:
        body = await logged_in(app)
        user_id, _ = ids(app, body)
        assert (await call(app, "POST", "/auth/logout", body["access_token"]))[0] == 204
        await app.state.device_list_cache_writer.redis.delete(device_list_key(uuid.UUID(user_id)))
        assert await internal_get(app, user_id) == (200, {"device_ids": []})
        assert await cached(app, user_id) == []

    async def test_a_user_who_never_had_a_device_is_an_empty_list(self, app: FastAPI) -> None:
        user_id = str(await new_user(app))
        assert await internal_get(app, user_id) == (200, {"device_ids": []})
        assert await cached(app, user_id) == []

    async def test_wrong_or_missing_token(self, app: FastAPI) -> None:
        user_id = str(uuid.uuid7())
        for token in (None, "", "wrong", NEW_TOKEN + "x", NEW_TOKEN[:-1]):
            status, err = await internal_get(app, user_id, token)
            assert (status, err["error"]) == (401, "unauthorized"), token
        assert await cached(app, user_id) is None

    async def test_malformed_user_id(self, app: FastAPI) -> None:
        status, err = await internal_get(app, "not-a-uuid")
        assert (status, err["error"]) == (422, "invalid_request")
        status, err = await internal_get(app, "not-a-uuid", "wrong")
        assert status == 401  # authentication comes first

    async def test_redis_down_still_answers(self, app: FastAPI, broken_set: list[int]) -> None:
        body = await logged_in(app)  # (its own write failed: a dirty row, removed here)
        user_id, device_id = ids(app, body)
        async with app.state.db.session() as s:
            await repos.clear_device_cache_dirty(s, uuid.UUID(user_id))
            await s.commit()
        broken_set[0] = 0
        assert await internal_get(app, user_id) == (200, {"device_ids": [device_id]})
        assert broken_set[0] == 1
        assert await dirty_users(app) == []  # nothing changed, so nothing is marked

    async def test_load_limit(self, app: FastAPI, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr("auth_service.api.internal.time.monotonic", lambda: 500.0)
        app.state.internal_limit = PerSecondLimit(2)
        user_id = str(await new_user(app))
        assert (await internal_get(app, user_id))[0] == 200
        assert (await internal_get(app, user_id, "wrong"))[0] == 401  # doesn't use up the limit
        assert (await internal_get(app, user_id))[0] == 200
        async with http(app) as c:
            r = await c.get(
                f"/internal/users/{user_id}/devices", headers={"X-Internal-Token": NEW_TOKEN}
            )
        assert r.status_code == 429
        assert r.headers["retry-after"] == "1"
        assert r.json()["error"] == "rate_limited"
        assert r.json()["retry_after_seconds"] == 1

    async def test_not_reachable_through_the_ingress_prefix(self, app: FastAPI) -> None:
        async with http(app) as c:
            r = await c.get(
                f"/auth/internal/users/{uuid.uuid7()}/devices",
                headers={"X-Internal-Token": NEW_TOKEN},
            )
        assert r.status_code == 404


async def user_get(app: FastAPI, user_id: str, token: str | None = NEW_TOKEN) -> tuple[int, Any]:
    headers = {"X-Internal-Token": token} if token is not None else {}
    async with http(app) as c:
        r = await c.get(f"/internal/users/{user_id}", headers=headers)
    return r.status_code, r.json()


@needs_db
@needs_redis
@pytest.mark.usefixtures("tokens_set")
class TestUserEndpoint:
    async def test_active_and_blocked_users(self, app: FastAPI) -> None:
        user_id = await new_user(app)
        assert await user_get(app, str(user_id)) == (
            200,
            {"user_id": str(user_id), "status": "active"},
        )
        async with app.state.db.session() as s:
            await s.execute(update(User).where(User.id == user_id).values(status="blocked"))
            await s.commit()
        assert (await user_get(app, str(user_id)))[1]["status"] == "blocked"

    async def test_unknown_user_is_404_and_writes_no_key(self, app: FastAPI) -> None:
        user_id = str(uuid.uuid7())
        status, err = await user_get(app, user_id)
        assert (status, err) == (404, {"error": "unknown_user", "message": "No user with this id"})
        assert await cached(app, user_id) is None

    async def test_wrong_or_missing_token_and_bad_id(self, app: FastAPI) -> None:
        user_id = str(await new_user(app))
        for uid in (user_id, str(uuid.uuid7())):
            for token in (None, "wrong"):
                status, err = await user_get(app, uid, token)
                assert (status, err["error"]) == (401, "unauthorized")
        status, err = await user_get(app, "not-a-uuid")
        assert (status, err["error"]) == (422, "invalid_request")

    async def test_shares_the_load_limit_with_the_devices_endpoint(
        self, app: FastAPI, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr("auth_service.api.internal.time.monotonic", lambda: 500.0)
        app.state.internal_limit = PerSecondLimit(1)
        user_id = str(uuid.uuid7())
        assert (await internal_get(app, user_id))[0] == 404
        assert (await user_get(app, user_id))[0] == 429


def test_internal_endpoint_is_not_in_the_api_docs(monkeypatch: pytest.MonkeyPatch) -> None:
    from auth_service.main import create_app

    monkeypatch.setenv("ENVIRONMENT", "dev")
    get_settings.cache_clear()
    try:
        schema = create_app().openapi()
    finally:
        get_settings.cache_clear()
    assert not [p for p in schema["paths"] if p.startswith("/internal")]


# ---- the sign-out push to the gateway ----


@pytest.fixture
async def gateway(app: FastAPI) -> AsyncIterator[Any]:
    """A pretend gateway "gw-1" subscribed to its channel."""
    pubsub = app.state.revoked.redis.pubsub()
    await pubsub.subscribe(channel("gw-1"))
    await pubsub.get_message(timeout=1)  # the subscribe confirmation
    yield pubsub
    await pubsub.aclose()


@needs_db
@needs_redis
class TestSignOutPush:
    async def test_connected_device_gets_closed(self, app: FastAPI, gateway: Any) -> None:
        body = await logged_in(app)
        _, device_id = ids(app, body)
        await app.state.revoked.redis.set(conn_key(uuid.UUID(device_id)), "gw-1")
        before = value("auth_signout_push_total", result="published")
        assert (await call(app, "POST", "/auth/logout", body["access_token"]))[0] == 204
        await app.state.revoked.drain()
        message = await gateway.get_message(ignore_subscribe_messages=True, timeout=2)
        assert message["channel"] == b"gateway:gw-1"
        assert json.loads(message["data"]) == {"type": "close_device", "device_id": device_id}
        assert value("auth_signout_push_total", result="published") == before + 1

    async def test_not_connected(self, app: FastAPI, gateway: Any) -> None:
        body = await logged_in(app)
        before = value("auth_signout_push_total", result="not_connected")
        await call(app, "POST", "/auth/logout", body["access_token"])
        await app.state.revoked.drain()
        assert value("auth_signout_push_total", result="not_connected") == before + 1
        assert await gateway.get_message(ignore_subscribe_messages=True, timeout=0.3) is None

    async def test_gateway_gone(self, app: FastAPI) -> None:
        body = await logged_in(app)
        _, device_id = ids(app, body)
        await app.state.revoked.redis.set(conn_key(uuid.UUID(device_id)), "gw-dead")
        before = value("auth_signout_push_total", result="no_receiver")
        await call(app, "POST", "/auth/logout", body["access_token"])
        await app.state.revoked.drain()
        assert value("auth_signout_push_total", result="no_receiver") == before + 1

    async def test_pushed_even_when_the_revoked_key_write_failed(
        self, app: FastAPI, gateway: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        body = await logged_in(app)
        _, device_id = ids(app, body)
        redis = app.state.revoked.redis
        await redis.set(conn_key(uuid.UUID(device_id)), "gw-1")

        class BrokenPipeline:
            def set(self, *args: Any, **kwargs: Any) -> None: ...

            async def execute(self) -> None:
                raise RedisConnectionError("down")

            async def __aenter__(self) -> BrokenPipeline:
                return self

            async def __aexit__(self, *args: object) -> None: ...

        monkeypatch.setattr(redis, "pipeline", lambda **kwargs: BrokenPipeline())
        await call(app, "POST", "/auth/logout", body["access_token"])
        await app.state.revoked.drain()
        message = await gateway.get_message(ignore_subscribe_messages=True, timeout=2)
        assert message is not None and json.loads(message["data"])["device_id"] == device_id

    async def test_push_failure_changes_nothing(
        self, app: FastAPI, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        body = await logged_in(app)
        _, device_id = ids(app, body)

        async def broken_get(*args: Any, **kwargs: Any) -> None:
            raise RedisConnectionError("down")

        monkeypatch.setattr(app.state.revoked.redis, "get", broken_get)
        before = value("auth_signout_push_total", result="error")
        assert (await call(app, "POST", "/auth/logout", body["access_token"]))[0] == 204
        await app.state.revoked.drain()
        assert value("auth_signout_push_total", result="error") == before + 1
        assert await app.state.revoked.redis.exists(f"revoked:device:{device_id}")

    async def test_login_replacing_the_primary_closes_the_old_phone(
        self, app: FastAPI, gateway: Any
    ) -> None:
        first = await logged_in(app)
        _, old_device = ids(app, first)
        await app.state.revoked.redis.set(conn_key(uuid.UUID(old_device)), "gw-1")
        await add_code(app, "654321")
        assert (await verify(app, "654321"))[0] == 200
        await app.state.revoked.drain()
        message = await gateway.get_message(ignore_subscribe_messages=True, timeout=2)
        assert json.loads(message["data"])["device_id"] == old_device

    async def test_the_resync_never_pushes(self, app: FastAPI, gateway: Any) -> None:
        body = await logged_in(app)
        _, device_id = ids(app, body)
        await call(app, "POST", "/auth/logout", body["access_token"])
        await app.state.revoked.drain()
        await app.state.revoked.redis.set(conn_key(uuid.UUID(device_id)), "gw-1")
        assert await app.state.revoked.resync(app.state.db) == 1
        assert await gateway.get_message(ignore_subscribe_messages=True, timeout=0.3) is None

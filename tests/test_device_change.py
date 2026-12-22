"""The one entry point for device changes (services/device_lists.device_change) and the check on
every SQL statement that enforces it (db/device_writes.py): a write to the devices table outside
the block is refused, whatever code produces it; inside, a change of the list marks the user dirty
and rewrites the Redis key after the commit, and nothing else does. Real Postgres + Redis, except
the statement-reading tests."""

import asyncio
import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
import sqlalchemy as sa
from fastapi import FastAPI
from sqlalchemy import delete, func, insert, select, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from auth_service.core.hashing import hash_secret
from auth_service.db import repos
from auth_service.db.device_writes import DeviceWriteOutsideDeviceChange, classify
from auth_service.db.models import Device, RefreshToken, User
from auth_service.services import devices
from auth_service.services.device_lists import device_change
from tests.conftest import needs_db, needs_redis, outside_the_app
from tests.test_device_lists import cached, dirty_users
from tests.test_devices import add_linked_device, call
from tests.test_otp_verify import add_code, add_user, ids, register, rows, verify
from tests.test_refresh import logged_in, refresh

# ---- helpers ----


@pytest.fixture
def change_writes(app: FastAPI, monkeypatch: pytest.MonkeyPatch) -> list[uuid.UUID]:
    """Every write step started after a device change (trigger "change"), in order, by user."""
    writer = app.state.device_list_cache_writer
    real_write = writer.write
    calls: list[uuid.UUID] = []

    async def recording_write(session: AsyncSession, user_id: uuid.UUID, trigger: str) -> Any:
        if trigger == "change":
            calls.append(user_id)
        return await real_write(session, user_id, trigger)

    monkeypatch.setattr(writer, "write", recording_write)
    return calls


async def lock_is_free(app: FastAPI, user_id: uuid.UUID) -> bool:
    """Whether another connection could take the user's lock right now (it lets go at once)."""
    classid, objid = repos.user_devices_lock_key(user_id)
    async with app.state.db.session() as other:
        free = await other.scalar(select(func.pg_try_advisory_xact_lock(classid, objid)))
        await other.rollback()
    return bool(free)


async def active_ids(app: FastAPI, user_id: uuid.UUID) -> list[uuid.UUID]:
    async with app.state.db.session() as s:
        return await repos.active_device_ids(s, user_id)


async def new_device(session: AsyncSession, user_id: uuid.UUID, role: str = "linked") -> Device:
    return await repos.add_device(
        session,
        user_id=user_id,
        platform="web" if role == "linked" else "ios",
        name=None,
        role=role,
        now=datetime.now(UTC),
    )


# ---- reading statements (no database) ----


@pytest.mark.parametrize(
    ("sql", "kind"),
    [
        # what SQLAlchemy sends for our own writes
        ("INSERT INTO devices (id, user_id) VALUES ($1::UUID, $2::UUID)", "change"),
        (
            "UPDATE devices SET revoked_at=$1::TIMESTAMP WITH TIME ZONE WHERE devices.id = $2::UUID"
            " AND devices.revoked_at IS NULL RETURNING devices.id",
            "change",
        ),
        (
            "UPDATE devices SET last_seen_at=$1::TIMESTAMP WITH TIME ZONE"
            " WHERE devices.id = $2::UUID",
            "touch",
        ),
        ("DELETE FROM devices WHERE devices.revoked_at < $1::TIMESTAMP WITH TIME ZONE", "cleanup"),
        ("DELETE FROM users WHERE users.id = $1::UUID", "change"),
        # other spellings
        ('update "public"."devices" set "name" = \'x\', revoked_at = now()', "change"),
        ("UPDATE /* hidden */ devices SET name = 'x'", "touch"),
        ("update devices d set user_id = $1", "change"),
        ("UPDATE devices SET name = coalesce($1, 'a')", "change"),  # can't read it: the worst
        (
            "UPDATE devices SET name=(SELECT x FROM y), revoked_at=now() WHERE devices.id = $1",
            "change",  # the subquery's FROM isn't the end of the SET list
        ),
        ("UPDATE devices SET last_seen_at=$1 WHERE devices.id = $2", "touch"),
        ("UPDATE devices", "change"),
        ("DELETE FROM devices WHERE devices.revoked_at < $1 OR true", "change"),
        ("WITH x AS (DELETE FROM devices WHERE id = $1 RETURNING id) SELECT * FROM x", "change"),
        ("TRUNCATE users, otp_challenges", "change"),
        ("COPY devices FROM STDIN", "change"),
        # not device writes
        ("SELECT devices.id FROM devices WHERE devices.user_id = $1 FOR UPDATE", None),
        ("UPDATE users SET status = $1 WHERE users.id = $2", None),
        ("INSERT INTO device_cache_dirty (user_id) SELECT $1", None),
        ("UPDATE refresh_tokens SET used_at = $1", None),
    ],
)
def test_classify(sql: str, kind: str | None) -> None:
    assert classify(sql) == kind


# ---- the check, against Postgres: each form of write ----

Write = Callable[[AsyncSession, uuid.UUID, uuid.UUID], Awaitable[Any]]


async def orm_add(s: AsyncSession, user_id: uuid.UUID, device_id: uuid.UUID) -> None:
    s.add(Device(user_id=user_id, platform="web", role="linked"))
    await s.flush()


async def orm_delete(s: AsyncSession, user_id: uuid.UUID, device_id: uuid.UUID) -> None:
    await s.delete(await s.get(Device, device_id))
    await s.flush()


async def orm_attribute(s: AsyncSession, user_id: uuid.UUID, device_id: uuid.UUID) -> None:
    device = await s.get(Device, device_id)
    assert device is not None
    device.revoked_at = datetime.now(UTC)
    await s.flush()


async def core_update(s: AsyncSession, user_id: uuid.UUID, device_id: uuid.UUID) -> None:
    await s.execute(update(Device).values(revoked_at=datetime.now(UTC)))


async def module_update(s: AsyncSession, user_id: uuid.UUID, device_id: uuid.UUID) -> None:
    await s.execute(sa.update(Device).values(revoked_at=datetime.now(UTC)))


async def table_update(s: AsyncSession, user_id: uuid.UUID, device_id: uuid.UUID) -> None:
    await s.execute(Device.__table__.update().values(revoked_at=datetime.now(UTC)))


async def core_insert(s: AsyncSession, user_id: uuid.UUID, device_id: uuid.UUID) -> None:
    await s.execute(
        insert(Device).values(id=uuid.uuid7(), user_id=user_id, platform="web", role="linked")
    )


async def raw_sql(s: AsyncSession, user_id: uuid.UUID, device_id: uuid.UUID) -> None:
    await s.execute(text("UPDATE devices SET revoked_at = now()"))


async def bulk_mappings(s: AsyncSession, user_id: uuid.UUID, device_id: uuid.UUID) -> None:
    row = {"id": uuid.uuid7(), "user_id": user_id, "platform": "web", "role": "linked"}
    await s.run_sync(lambda sync: sync.bulk_insert_mappings(Device.__mapper__, [row]))


async def delete_user(s: AsyncSession, user_id: uuid.UUID, device_id: uuid.UUID) -> None:
    await s.execute(delete(User).where(User.id == user_id))  # Postgres deletes their devices


async def orm_delete_user(s: AsyncSession, user_id: uuid.UUID, device_id: uuid.UUID) -> None:
    await s.delete(await s.get(User, user_id))
    await s.flush()


CHANGES: list[Write] = [
    orm_add,
    orm_delete,
    orm_attribute,
    core_update,
    module_update,
    table_update,
    core_insert,
    raw_sql,
    bulk_mappings,
    delete_user,
]
# Refused outside too. Not in CHANGES: an ORM delete of a user first sets its devices' user_id to
# NULL (the relationship has no passive_deletes), which Postgres refuses (NOT NULL) inside a block
# as well; no code deletes users that way today.
REFUSED = [*CHANGES, orm_delete_user]


async def devices_now(app: FastAPI) -> list[tuple[uuid.UUID, datetime | None]]:
    return sorted((d.id, d.revoked_at) for d in await rows(app, Device))


@needs_db
@needs_redis
class TestTheCheck:
    @pytest.mark.parametrize("write", REFUSED, ids=lambda w: w.__name__)
    async def test_outside_device_change_it_is_refused(self, app: FastAPI, write: Write) -> None:
        user_id, device_id = (uuid.UUID(i) for i in ids(app, await logged_in(app)))
        before = await devices_now(app)
        async with app.state.db.session() as s:
            with pytest.raises(DeviceWriteOutsideDeviceChange, match="device_change"):
                await write(s, user_id, device_id)
            await s.rollback()
        assert await devices_now(app) == before  # nothing was written
        assert len(await rows(app, User)) == 1

    @pytest.mark.parametrize("write", CHANGES, ids=lambda w: w.__name__)
    async def test_inside_device_change_it_marks_and_writes_redis(
        self, app: FastAPI, write: Write, change_writes: list[uuid.UUID]
    ) -> None:
        user_id, device_id = (uuid.UUID(i) for i in ids(app, await logged_in(app)))
        await app.state.device_list_cache_writer.redis.delete(f"devices:{user_id}")
        change_writes.clear()
        writer = app.state.device_list_cache_writer
        async with app.state.db.session() as s, device_change(s, writer, user_id):
            await write(s, user_id, device_id)
        assert change_writes == [user_id]  # the writer itself marked nothing
        async with app.state.db.session() as s:
            user_left = await repos.user_exists(s, user_id)
        expected = [str(d) for d in await active_ids(app, user_id)] if user_left else None
        assert await cached(app, str(user_id)) == expected  # a deleted user: no key at all
        assert await dirty_users(app) == []

    async def test_touching_other_columns_changes_nothing(
        self, app: FastAPI, change_writes: list[uuid.UUID]
    ) -> None:
        # What every token refresh does (last_seen_at): allowed in the block, no Redis write.
        user_id, device_id = (uuid.UUID(i) for i in ids(app, await logged_in(app)))
        await app.state.device_list_cache_writer.redis.delete(f"devices:{user_id}")
        change_writes.clear()
        writer = app.state.device_list_cache_writer
        async with app.state.db.session() as s, device_change(s, writer, user_id):
            device = await s.get(Device, device_id)
            assert device is not None
            device.last_seen_at = datetime.now(UTC)
            device.name = "renamed"
            await s.flush()
            await s.execute(update(Device).values(last_seen_at=datetime.now(UTC)))
        assert change_writes == []
        assert await cached(app, str(user_id)) is None
        assert await dirty_users(app) == []
        [stored] = await rows(app, Device)
        assert stored.name == "renamed"  # committed all the same

    async def test_a_last_seen_update_outside_is_refused_too(self, app: FastAPI) -> None:
        await logged_in(app)
        async with app.state.db.session() as s:
            with pytest.raises(DeviceWriteOutsideDeviceChange):
                await s.execute(update(Device).values(last_seen_at=datetime.now(UTC)))
            await s.rollback()

    async def test_the_cleanup_delete_is_allowed_anywhere(self, app: FastAPI) -> None:
        await logged_in(app)
        await outside_the_app("UPDATE devices SET revoked_at = now() - interval '40 days'")
        cutoff = datetime.now(UTC) - timedelta(days=30)
        async with app.state.db.session() as s:
            assert await repos.delete_devices_revoked_before(s, cutoff) == 1
            await s.commit()
        assert await rows(app, Device) == []

    async def test_the_permission_ends_with_the_block(self, app: FastAPI) -> None:
        # Tied to the block's transaction: after its commit the same session (and the same pooled
        # connection) is refused again.
        user_id, _ = (uuid.UUID(i) for i in ids(app, await logged_in(app)))
        writer = app.state.device_list_cache_writer
        async with app.state.db.session() as s:
            async with device_change(s, writer, user_id):
                await new_device(s, user_id)
            with pytest.raises(DeviceWriteOutsideDeviceChange):
                await new_device(s, user_id)
            await s.rollback()
        for _ in range(3):  # whichever pooled connection comes next
            async with app.state.db.session() as other:
                with pytest.raises(DeviceWriteOutsideDeviceChange):
                    await new_device(other, user_id)

    async def test_a_commit_inside_the_block_is_caught(self, app: FastAPI) -> None:
        user = await add_user(app)
        writer = app.state.device_list_cache_writer
        async with app.state.db.session() as s:
            with pytest.raises(DeviceWriteOutsideDeviceChange):
                async with device_change(s, writer, user.id):
                    await s.commit()  # not allowed: ends the block's permission
                    await new_device(s, user.id)
            with pytest.raises(RuntimeError, match="ended inside the block"):
                async with device_change(s, writer, user.id):
                    await s.commit()
        assert await rows(app, Device) == []


# ---- device_change ----


@needs_db
@needs_redis
class TestDeviceChange:
    async def test_commits_then_writes_once(
        self, app: FastAPI, change_writes: list[uuid.UUID]
    ) -> None:
        user = await add_user(app)
        writer = app.state.device_list_cache_writer
        async with app.state.db.session() as s:
            async with device_change(s, writer, user.id):
                assert not await lock_is_free(app, user.id)  # held from the start of the block
                first = await new_device(s, user.id, "primary")
                second = await new_device(s, user.id)
                assert change_writes == []  # nothing before the commit
            assert change_writes == [user.id]  # once, though the list changed twice
        assert await cached(app, str(user.id)) == [str(first.id), str(second.id)]
        assert await dirty_users(app) == []
        assert await lock_is_free(app, user.id)

    async def test_a_block_that_changes_nothing_writes_nothing(
        self, app: FastAPI, change_writes: list[uuid.UUID]
    ) -> None:
        user = await add_user(app)
        writer = app.state.device_list_cache_writer
        async with app.state.db.session() as s, device_change(s, writer, user.id):
            await repos.active_device_ids(s, user.id)
        assert change_writes == []
        assert await cached(app, str(user.id)) is None
        assert await dirty_users(app) == []
        assert await lock_is_free(app, user.id)

    async def test_an_exception_rolls_everything_back(
        self, app: FastAPI, change_writes: list[uuid.UUID]
    ) -> None:
        user_id, device_id = (uuid.UUID(i) for i in ids(app, await logged_in(app)))
        await app.state.device_list_cache_writer.redis.delete(f"devices:{user_id}")
        change_writes.clear()
        async with app.state.db.session() as s:
            with pytest.raises(RuntimeError, match="boom"):
                async with device_change(s, app.state.device_list_cache_writer, user_id):
                    await new_device(s, user_id)
                    await repos.revoke_device(
                        s, user_id=user_id, device_id=device_id, now=datetime.now(UTC)
                    )
                    raise RuntimeError("boom")
            # Still inside the session: the rollback has released the lock already.
            assert await lock_is_free(app, user_id)
        assert change_writes == []
        assert await cached(app, str(user_id)) is None
        assert await dirty_users(app) == []
        [device] = await rows(app, Device)
        assert device.revoked_at is None

    async def test_a_failed_commit_rolls_back_and_writes_nothing(
        self, app: FastAPI, change_writes: list[uuid.UUID], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        user = await add_user(app)
        writer = app.state.device_list_cache_writer
        rolled_back = [0]
        async with app.state.db.session() as s:
            real_rollback = s.rollback

            async def failing_commit() -> None:
                raise OSError("connection lost at COMMIT")

            async def counting_rollback() -> None:
                rolled_back[0] += 1
                await real_rollback()

            monkeypatch.setattr(s, "commit", failing_commit)
            monkeypatch.setattr(s, "rollback", counting_rollback)
            with pytest.raises(OSError, match="COMMIT"):
                async with device_change(s, writer, user.id):
                    await new_device(s, user.id)
            assert rolled_back[0] == 1  # by device_change itself
            assert await lock_is_free(app, user.id)
        assert change_writes == []
        assert await cached(app, str(user.id)) is None
        assert await rows(app, Device) == []
        assert await dirty_users(app) == []

    async def test_a_failed_savepoint_keeps_the_change_recorded(
        self, app: FastAPI, change_writes: list[uuid.UUID]
    ) -> None:
        # No code uses savepoints today; it stays correct if one comes: a savepoint doesn't end
        # the block's permission, an INSERT undone by its savepoint leaves the block's earlier
        # change recorded (and the lock held), and the list is written once, after the commit.
        user_id, primary = ids(app, await logged_in(app))
        uid = uuid.UUID(user_id)
        change_writes.clear()
        writer = app.state.device_list_cache_writer
        async with app.state.db.session() as s, device_change(s, writer, uid):
            linked = await new_device(s, uid)
            with pytest.raises(IntegrityError):
                async with s.begin_nested():
                    await new_device(s, uid, "primary")  # a second active primary
            assert not await lock_is_free(app, uid)  # the outer hold survives
            await new_device(s, uid)  # still allowed after the savepoint
        assert change_writes == [uid]
        assert await cached(app, user_id) == [str(d) for d in await active_ids(app, uid)]
        assert str(linked.id) in (await cached(app, user_id) or []) and primary in (
            await cached(app, user_id) or []
        )
        assert await dirty_users(app) == []

    async def test_a_redis_failure_never_fails_the_change(
        self, app: FastAPI, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        writer = app.state.device_list_cache_writer

        async def broken_write(*args: Any) -> Any:
            raise RuntimeError("anything, even a Postgres error in the write step")

        user = await add_user(app)
        monkeypatch.setattr(writer, "write", broken_write)
        async with app.state.db.session() as s, device_change(s, writer, user.id):
            await new_device(s, user.id)
        assert len(await rows(app, Device)) == 1  # committed
        assert await dirty_users(app) == [str(user.id)]  # the loop's job now


# ---- every flow: the key is right right after the reply, no dirty row ----


@needs_db
@needs_redis
class TestFlows:
    async def test_first_login(self, app: FastAPI, change_writes: list[uuid.UUID]) -> None:
        user_id, device_id = ids(app, await logged_in(app))  # a user with no device yet
        assert change_writes == [uuid.UUID(user_id)]
        assert await cached(app, user_id) == [device_id]
        assert await dirty_users(app) == []

    async def test_login_replacing_the_primary(
        self, app: FastAPI, change_writes: list[uuid.UUID]
    ) -> None:
        user_id, _ = ids(app, await logged_in(app))
        await add_code(app, "654321")
        _, second = await verify(app, "654321")
        assert change_writes == [uuid.UUID(user_id)] * 2
        assert await cached(app, user_id) == [ids(app, second)[1]]
        assert await dirty_users(app) == []

    async def test_register(self, app: FastAPI, change_writes: list[uuid.UUID]) -> None:
        await add_code(app)
        _, reg = await verify(app)
        _, body = await register(app, reg["registration_token"])
        user_id, device_id = ids(app, body)
        assert change_writes == [uuid.UUID(user_id)]
        assert await cached(app, user_id) == [device_id]
        assert await dirty_users(app) == []

    async def test_register_race_lost_changes_nothing(
        self, app: FastAPI, change_writes: list[uuid.UUID]
    ) -> None:
        await add_code(app)
        _, reg = await verify(app)
        await add_user(app)  # the number got an account meanwhile
        status, body = await register(app, reg["registration_token"])
        assert (status, body["error"]) == (409, "already_registered")
        assert change_writes == []
        assert await dirty_users(app) == []
        assert await rows(app, Device) == []

    async def test_logout(self, app: FastAPI, change_writes: list[uuid.UUID]) -> None:
        body = await logged_in(app)
        user_id, _ = ids(app, body)
        change_writes.clear()
        assert (await call(app, "POST", "/auth/logout", body["access_token"]))[0] == 204
        assert change_writes == [uuid.UUID(user_id)]
        assert await cached(app, user_id) == []
        assert await dirty_users(app) == []

    async def test_remove_a_linked_device(
        self, app: FastAPI, change_writes: list[uuid.UUID]
    ) -> None:
        body = await logged_in(app)
        user_id, primary = ids(app, body)
        linked, _ = await add_linked_device(app, user_id)
        change_writes.clear()
        path = f"/auth/devices/{linked}"
        assert (await call(app, "DELETE", path, body["access_token"]))[0] == 204
        assert change_writes == [uuid.UUID(user_id)]
        assert await cached(app, user_id) == [primary]
        assert await dirty_users(app) == []

    async def test_refresh_reuse(self, app: FastAPI, change_writes: list[uuid.UUID]) -> None:
        body = await logged_in(app)
        user_id, _ = ids(app, body)
        a = body["refresh_token"]
        b = (await refresh(app, a))[1]["refresh_token"]
        await refresh(app, b)
        change_writes.clear()
        assert (await refresh(app, a))[0] == 401
        assert change_writes == [uuid.UUID(user_id)]
        assert await cached(app, user_id) == []
        assert await dirty_users(app) == []
        [device] = await rows(app, Device)
        assert device.revoked_at is not None  # committed before the 401


# ---- flows that change nothing write nothing ----


@needs_db
@needs_redis
class TestNoChangeNoWrite:
    @pytest.fixture
    async def session_body(self, app: FastAPI, change_writes: list[uuid.UUID]) -> dict[str, Any]:
        body = await logged_in(app)
        await app.state.device_list_cache_writer.redis.delete(f"devices:{ids(app, body)[0]}")
        change_writes.clear()
        return body

    async def assert_nothing_written(
        self, app: FastAPI, body: dict[str, Any], change_writes: list[uuid.UUID]
    ) -> None:
        user_id = ids(app, body)[0]
        assert change_writes == []
        assert await cached(app, user_id) is None
        assert await dirty_users(app) == []
        assert await lock_is_free(app, uuid.UUID(user_id))

    async def test_rotation_and_retry(
        self, app: FastAPI, session_body: dict[str, Any], change_writes: list[uuid.UUID]
    ) -> None:
        a = session_body["refresh_token"]
        assert (await refresh(app, a))[0] == 200  # rotated
        assert (await refresh(app, a))[0] == 200  # retried (lost reply)
        await self.assert_nothing_written(app, session_body, change_writes)

    async def test_logout_of_a_signed_out_device(
        self, app: FastAPI, session_body: dict[str, Any], change_writes: list[uuid.UUID]
    ) -> None:
        await outside_the_app("UPDATE devices SET revoked_at = now()")
        assert (await call(app, "POST", "/auth/logout", session_body["access_token"]))[0] == 204
        await self.assert_nothing_written(app, session_body, change_writes)

    @pytest.mark.parametrize("reason", ["unknown", "expired", "device_revoked", "blocked"])
    async def test_every_refresh_reject(
        self,
        app: FastAPI,
        session_body: dict[str, Any],
        change_writes: list[uuid.UUID],
        reason: str,
    ) -> None:
        token = session_body["refresh_token"]
        async with app.state.db.session() as s:
            match reason:
                case "unknown":
                    token = "not-a-token"  # noqa: S105
                case "expired":
                    await s.execute(
                        update(RefreshToken)
                        .where(RefreshToken.token_hash == hash_secret(token))
                        .values(expires_at=datetime.now(UTC) - timedelta(seconds=1))
                    )
                case "device_revoked":
                    await outside_the_app("UPDATE devices SET revoked_at = now()")
                case "blocked":
                    await s.execute(update(User).values(status="blocked"))
            await s.commit()
        status, _ = await refresh(app, token)
        assert status == (403 if reason == "blocked" else 401)
        await self.assert_nothing_written(app, session_body, change_writes)
        [device] = await rows(app, Device)
        assert (device.revoked_at is not None) == (reason == "device_revoked")


# ---- Change B: logout doesn't look the device up ----


@needs_db
@needs_redis
class TestLogoutWithoutLookup:
    async def test_logout_and_remove_never_look_up_the_owner(
        self, app: FastAPI, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        body = await logged_in(app)
        user_id, _ = ids(app, body)
        linked, _ = await add_linked_device(app, user_id)

        async def must_not_be_called(*args: Any) -> None:
            raise AssertionError("device_user_id called")

        monkeypatch.setattr(repos, "device_user_id", must_not_be_called)
        token = body["access_token"]
        assert (await call(app, "DELETE", f"/auth/devices/{linked}", token))[0] == 204
        assert (await call(app, "POST", "/auth/logout", token))[0] == 204
        assert await cached(app, user_id) == []

    async def test_logout_of_a_device_deleted_by_cleanup(
        self, app: FastAPI, change_writes: list[uuid.UUID]
    ) -> None:
        body = await logged_in(app)
        user_id, _ = ids(app, body)
        # What the cleanup job does, 30 days after the sign-out.
        await outside_the_app("DELETE FROM devices")
        await outside_the_app("DELETE FROM device_cache_dirty")
        change_writes.clear()
        assert (await call(app, "POST", "/auth/logout", body["access_token"]))[0] == 204
        assert change_writes == []
        assert await dirty_users(app) == []
        assert await lock_is_free(app, uuid.UUID(user_id))


# ---- concurrency: the last write holds the newest list ----


@needs_db
@needs_redis
class TestConcurrency:
    async def test_parallel_logins_of_one_user(self, app: FastAPI) -> None:
        user = await add_user(app)
        writer = app.state.device_list_cache_writer
        phone = devices.DeviceInfo("ios", None)

        async def one_login() -> None:
            async with app.state.db.session() as s, device_change(s, writer, user.id):
                await devices.replace_primary(
                    s, user.id, phone, app.state.revoked, datetime.now(UTC)
                )
                await asyncio.sleep(0.05)  # overlap

        await asyncio.gather(*(one_login() for _ in range(4)))
        active = [d for d in await rows(app, Device) if d.revoked_at is None]
        assert len(active) == 1
        assert await cached(app, str(user.id)) == [str(active[0].id)]
        assert await dirty_users(app) == []

    async def test_reuse_racing_a_refresh(self, app: FastAPI) -> None:
        body = await logged_in(app)
        user_id, _ = ids(app, body)
        a = body["refresh_token"]
        b = (await refresh(app, a))[1]["refresh_token"]
        c = (await refresh(app, b))[1]["refresh_token"]
        await asyncio.gather(refresh(app, a), refresh(app, c), refresh(app, a))
        assert await cached(app, user_id) == []  # whatever the order, the device is out
        assert await dirty_users(app) == []

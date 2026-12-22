"""Each user's active devices, kept in the Redis db shared with chat-service (phase 9).

chat-service fans a message out to every device of a user, but it can't read our database. So we
keep, in the shared Redis (SHARED_REDIS_URL, db 2 in the cluster):

  devices:<user_id>   JSON array of the ids of the user's active devices (`revoked_at IS NULL`),
                      oldest first, e.g. ["0193…","0193…"]; [] when there are none. Written with
                      EX 86400 (chat-service reads it with GETEX … EX 86400, so a list in use
                      never expires). Missing: chat-service asks GET /internal/users/{id}/devices.
                      Only for a user that exists: for an unknown (or deleted) user the key is
                      deleted, never written as [], so chat-service can tell "no such user" (no key,
                      and the endpoint answers 404) from "a user with no devices" ([]).

A blocked user's devices are listed as usual: blocking doesn't sign devices out.

The rules that keep the key right (Postgres is the truth, the key a copy):
  1. One lock per user (`repos.lock_user_devices`, a Postgres advisory lock held until the end of
     the transaction). **One rule:** every transaction that touches a user's devices or refresh
     tokens takes it first: login, register, logout, removing a device, every token refresh, and
     the write step below. No device row is locked with FOR UPDATE: holding the user's lock is
     what makes them take turns, and with a single lock they can't deadlock.
  2. In the same transaction the change inserts a `device_cache_dirty` row for the user.
  3. After the commit, before replying, the **write step** (`DeviceListCacheWriter.write`): a
     new short transaction takes the lock, reads the active ids fresh, SETs the key (200 ms at most,
     behind a circuit breaker), and on success deletes the dirty row. If the user doesn't exist
     (deleted, or an id chat-service asked about), it DELetes the key instead, the same way. A
     Redis failure keeps the dirty row and never fails the request: the per-minute loop
     (`rewrite_dirty`) retries every dirty user.
  Under the lock the read always sees the latest committed change, so whichever write comes last
  writes the newest list. Why the change takes the lock too: without it, a write step could read
  the list, then a change commit and insert its dirty row (already there, so nothing new), then
  the write step delete the row: if the change's own write then failed, the key would stay stale
  for good.

**One entry point, so no step can be forgotten:**

    async with device_change(session, device_list_cache_writer, user_id):
        ...  # reads, then repos.add_device / services.revocation.revoke_device

  - `device_change` does all three rules: the lock on entering (so reads inside the block, like
    login's "which phone is the primary now?", are under it); at the end, if the block changed
    the list, the dirty row, then the commit, then the write step. An exception rolls everything
    back (which also releases the lock), writes nothing and goes on up. Code inside never commits
    or rolls back itself.
  - The writers (`repos.add_device`, `repos.revoke_device`) do nothing extra. A check on every SQL
    statement (db/device_writes.py) refuses any write to the devices table (and any delete of
    users) outside a device_change block, whatever code produced it, and inside one records
    whether the list changed. A block that changed nothing (logout of a signed-out device, a
    normal token refresh, which only updates `last_seen_at`) writes nothing to Redis.
  Linked devices (QR, step 10) will change the list the same way.
"""

import asyncio
import json
import logging
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Literal, NamedTuple

from circuitbreaker import CircuitBreaker, CircuitBreakerError
from redis.asyncio import Redis
from redis.exceptions import RedisError
from sqlalchemy.ext.asyncio import AsyncSession

from auth_service.core.metrics import DEVICE_LIST_WRITES
from auth_service.db import device_writes, repos
from auth_service.db.engine import Database

log = logging.getLogger(__name__)

KEY_PREFIX = "devices:"
KEY_TTL_SECONDS = 86400  # chat-service renews it with GETEX … EX 86400 on every read
RESYNC_BATCH = 500  # dirty users rewritten per loop round, the oldest first
BREAKER_FAILURES = 3  # failed SETs in a row that open the circuit breaker
BREAKER_RECOVERY_SECONDS = 5  # how long it stays open before calls go through again

Trigger = Literal["change", "loop", "endpoint"]


def device_list_key(user_id: uuid.UUID) -> str:
    return f"{KEY_PREFIX}{user_id}"


def device_list_value(device_ids: list[uuid.UUID]) -> str:
    return json.dumps([str(d) for d in device_ids], separators=(",", ":"))


class WriteResult(NamedTuple):
    """What the write step found and did."""

    device_ids: list[uuid.UUID] | None  # the active device ids ([] = none); None = no such user
    written: bool  # Redis now matches Postgres (the key set, or deleted for no user)


class DeviceListCacheWriter:
    """Writes the device-list cache in the shared Redis (SHARED_REDIS_URL, required): reads a
    user's active devices from Postgres (the truth) and writes them to `devices:<user_id>`. It
    never reads the Redis key; chat-service does. One instance per app
    (`app.state.device_list_cache_writer`, created in main.lifespan), because the circuit breaker
    below must remember failures across requests.

    The Redis SET (or DEL, for a user that doesn't exist) sits behind a circuit breaker (the
    `circuitbreaker` library), one per instance: after BREAKER_FAILURES failures in a row (error
    or timeout) it opens, and for
    BREAKER_RECOVERY_SECONDS every write is skipped without touching Redis. Then calls go through
    again (half-open): the first success closes it, a failure opens it for another round. Why: each
    write step holds a database connection (and the user's lock) while it waits for Redis; with
    Redis hanging, every change would hold one for the whole timeout and the pool (10 per pod)
    would run dry. A skipped write is a failed write: the dirty row stays for the loop.
    """

    def __init__(self, redis: Redis, write_timeout_seconds: float) -> None:
        self.redis = redis
        self.write_timeout_seconds = write_timeout_seconds
        self.breaker = CircuitBreaker(
            failure_threshold=BREAKER_FAILURES,
            recovery_timeout=BREAKER_RECOVERY_SECONDS,
            expected_exception=(RedisError, TimeoutError),
            name="device_list_redis",
        )
        # Decorating a bound method per instance (not the class), so each instance (each test
        # app) has its own breaker state.
        self._guarded_store = self.breaker(self._store)

    async def _store(self, user_id: uuid.UUID, device_ids: list[uuid.UUID] | None) -> None:
        """SET the user's list, or DEL the key when the user doesn't exist (None)."""
        key = device_list_key(user_id)
        async with asyncio.timeout(self.write_timeout_seconds):
            if device_ids is None:
                await self.redis.delete(key)
            else:
                await self.redis.set(key, device_list_value(device_ids), ex=KEY_TTL_SECONDS)

    async def write(
        self, session: AsyncSession, user_id: uuid.UUID, trigger: Trigger
    ) -> WriteResult:
        """Rule 3, the write step, in a new transaction on `session` (any earlier one must be
        committed). Writes the user's active device ids to the key; for a user that doesn't exist,
        deletes the key instead (never `[]`: that would read as "a user with no devices", and a
        stale list of a deleted user would live on, since chat-service renews its TTL on every
        read). A Redis failure (or an open breaker) is logged and counted, never raised; a
        Postgres failure raises."""
        await repos.lock_user_devices(session, user_id)
        device_ids: list[uuid.UUID] | None = None
        if await repos.user_exists(session, user_id):
            device_ids = await repos.active_device_ids(session, user_id)
        try:
            await self._guarded_store(user_id, device_ids)
        except CircuitBreakerError:
            await session.rollback()  # Redis wasn't touched; the dirty row (if any) stays
            DEVICE_LIST_WRITES.labels(trigger, "skipped").inc()
            return WriteResult(device_ids, written=False)
        except RedisError, TimeoutError:
            await session.rollback()  # the dirty row (if any) stays for the loop
            log.warning(
                "device list not written to redis; the loop will",
                extra={"user_id": str(user_id), "trigger": trigger},
            )
            DEVICE_LIST_WRITES.labels(trigger, "error").inc()
            return WriteResult(device_ids, written=False)
        await repos.clear_device_cache_dirty(session, user_id)  # (none for a missing user)
        await session.commit()
        DEVICE_LIST_WRITES.labels(trigger, "ok").inc()
        return WriteResult(device_ids, written=True)

    async def rewrite_dirty(self, db: Database) -> int:
        """The loop's part (services/revocation.resync_loop): rewrite the oldest dirty users'
        lists, each with the write step. Stops at the first failed or skipped write (Redis is
        down: the rest would fail the same way); the next round goes on. Returns how many were
        written. Every pod runs it; two pods writing one user is harmless."""
        async with db.session() as session:
            user_ids = await repos.device_cache_dirty_users(session, RESYNC_BATCH)
        written = 0
        for user_id in user_ids:
            async with db.session() as session:
                result = await self.write(session, user_id, "loop")
            if not result.written:
                break
            written += 1
        return written


@asynccontextmanager
async def device_change(
    session: AsyncSession, device_list_cache_writer: DeviceListCacheWriter, user_id: uuid.UUID
) -> AsyncIterator[None]:
    """The one way to run a transaction that may change a user's devices (or touches their refresh
    tokens, which take the same lock). Guarantees:
      - on entering, the user's lock is held (until the commit or rollback below), and the devices
        table may be written (db/device_writes.py refuses it anywhere else);
      - the block ends normally: if a statement in it changed the user's device list, the user's
        `device_cache_dirty` row is inserted; then commit, then (only if it changed) the write step,
        awaited before the caller goes on (so before the reply). The write never raises: the change
        is committed, so the reply must go out; a failed write leaves the dirty row to the loop. A
        block that changed nothing (a normal token refresh) touches no Redis;
      - the block or the commit raises: roll back (nothing changed, the lock released), write
        nothing, re-raise.
    One block, one user: the dirty row and the Redis write are for `user_id`, so code inside
    changes only that user's devices (every caller passes the same id to its writes).
    Code inside must not commit or roll back (that would end the block's permission: the next write
    is refused, and the end of the block raises): an outcome that should become an error after a
    committed change (refresh-token reuse) is returned from the block and raised after it."""
    await repos.lock_user_devices(session, user_id)
    scope = await device_writes.open_scope(session)
    try:
        yield
        await session.flush()  # pending ORM changes go out now, while the scope is open
        if not await device_writes.scope_is_open(session, scope):
            raise RuntimeError("device_change: the transaction ended inside the block")
        if scope.changed:
            await repos.mark_device_cache_dirty(session, user_id)
        await session.commit()  # ends the scope (db/device_writes.py)
    except BaseException:
        # The block or the COMMIT failed: nothing is kept (a second rollback upstream is a no-op).
        await session.rollback()
        raise
    if scope.changed:
        await _write_after_change(device_list_cache_writer, session, user_id)


async def _write_after_change(
    writer: DeviceListCacheWriter, session: AsyncSession, user_id: uuid.UUID
) -> None:
    """The write step after a committed change. Never raises (see device_change)."""
    try:
        await writer.write(session, user_id, "change")
    except Exception:
        await session.rollback()
        log.exception("device list write failed; the loop will", extra={"user_id": str(user_id)})
        DEVICE_LIST_WRITES.labels("change", "error").inc()

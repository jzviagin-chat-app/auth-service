"""Data access functions (one group per table): the only place with SQL.

They never commit: the caller (a service) decides where the transaction ends.

Writing the `devices` table (here: `add_device`, `revoke_device`) is allowed only inside
services/device_lists.device_change(...): a check on every SQL statement refuses it anywhere else
(db/device_writes.py). The writers themselves do nothing extra: device_change holds the user's lock,
and it marks the user dirty and rewrites the Redis key when a statement in the block changed the
list. The one exception is `delete_devices_revoked_before` (the cleanup job: rows already signed
out, so no list changes).
"""

import uuid
from datetime import date, datetime
from typing import Any, cast

from sqlalchemy import CursorResult, delete, exists, func, literal, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from auth_service.db.models import (
    Device,
    DeviceCacheDirty,
    OtpChallenge,
    RefreshToken,
    SmsDailyUsage,
    User,
)

# ---- sms_daily_usage ----


async def reserve_daily_sms(session: AsyncSession, day: date, cap: int) -> bool:
    """Count one SMS for `day` if we're still under `cap`. False = cap reached, don't send.

    Exact even when several pods race: the UPDATE locks the day's row, and Postgres re-checks
    `sent < cap` after waiting for the lock, so the count can never pass the cap. The lock is held
    until the caller commits.
    """
    # Make sure the day's row exists (a no-op if another request already created it).
    await session.execute(
        insert(SmsDailyUsage).values(day=day, sent=0).on_conflict_do_nothing(index_elements=["day"])
    )
    result = await session.execute(
        update(SmsDailyUsage)
        .where(SmsDailyUsage.day == day, SmsDailyUsage.sent < cap)
        .values(sent=SmsDailyUsage.sent + 1)
        .returning(SmsDailyUsage.sent)
    )
    return result.scalar_one_or_none() is not None


# ---- otp_challenges ----


async def insert_otp_challenge(
    session: AsyncSession,
    *,
    phone_e164: str,
    code_hash: bytes,
    expires_at: datetime,
    request_ip: str | None,
) -> OtpChallenge:
    challenge = OtpChallenge(
        phone_e164=phone_e164, code_hash=code_hash, expires_at=expires_at, request_ip=request_ip
    )
    session.add(challenge)
    await session.flush()  # sends the INSERT now (inside the transaction), so errors surface here
    return challenge


async def latest_otp_challenge_for_update(
    session: AsyncSession, phone_e164: str
) -> OtpChallenge | None:
    """The newest challenge for this phone, locked until the caller commits (SELECT ... FOR UPDATE).

    The lock makes two parallel verify requests for one phone take turns, so a code can't be used
    twice and every wrong attempt is counted.
    """
    result = await session.scalars(
        select(OtpChallenge)
        .where(OtpChallenge.phone_e164 == phone_e164)
        .order_by(OtpChallenge.created_at.desc(), OtpChallenge.id.desc())
        .limit(1)
        .with_for_update()
    )
    return result.first()


async def challenge_by_registration_hash_for_update(
    session: AsyncSession, token_hash: bytes
) -> OtpChallenge | None:
    """The challenge holding this registration token, locked until the caller commits."""
    result = await session.scalars(
        select(OtpChallenge)
        .where(OtpChallenge.registration_token_hash == token_hash)
        .with_for_update()
    )
    return result.first()


async def delete_otp_challenges_created_before(session: AsyncSession, cutoff: datetime) -> int:
    """Delete old challenges; returns how many rows went."""
    result = cast(
        CursorResult[Any],
        await session.execute(delete(OtpChallenge).where(OtpChallenge.created_at < cutoff)),
    )
    return result.rowcount


# ---- users / devices ----


async def user_exists(session: AsyncSession, user_id: uuid.UUID) -> bool:
    return bool(await session.scalar(select(exists().where(User.id == user_id))))


async def get_user_by_phone(session: AsyncSession, phone_e164: str) -> User | None:
    result = await session.scalars(select(User).where(User.phone_e164 == phone_e164))
    return result.first()


async def get_user_by_id(session: AsyncSession, user_id: uuid.UUID) -> User | None:
    return await session.get(User, user_id)


async def insert_user(
    session: AsyncSession,
    *,
    phone_e164: str,
    display_name: str,
    user_id: uuid.UUID | None = None,
) -> User:
    """Raises IntegrityError (at the flush) if the phone already has an account. `user_id`: an id
    chosen beforehand (register locks it before the insert); a new UUIDv7 if left out."""
    user = User(phone_e164=phone_e164, display_name=display_name)
    if user_id is not None:
        user.id = user_id
    session.add(user)
    await session.flush()
    return user


# The partial unique index that allows one active primary device per user (migration 0004).
ONE_ACTIVE_PRIMARY = "uq_devices_one_active_primary"


def violates(error: IntegrityError, constraint: str) -> bool:
    """Whether Postgres reported `constraint` as the one this error broke. SQLAlchemy wraps the
    driver's error: `error.orig` is SQLAlchemy's adapter, and its `__cause__` is asyncpg's own
    exception, which carries the name Postgres sent (`constraint_name`; checked against a real
    Postgres in tests/test_otp_verify.py)."""
    driver_error = getattr(error.orig, "__cause__", None)
    return getattr(driver_error, "constraint_name", None) == constraint


async def add_device(
    session: AsyncSession,
    *,
    user_id: uuid.UUID,
    platform: str,
    name: str | None,
    role: str,
    now: datetime,
) -> Device:
    """A new active device. Only inside device_change(...) (top of this file). Raises
    IntegrityError (at the flush) for a second active primary of the same user."""
    device = Device(user_id=user_id, platform=platform, name=name, role=role, last_seen_at=now)
    session.add(device)
    await session.flush()
    return device


async def active_primary_id(session: AsyncSession, user_id: uuid.UUID) -> uuid.UUID | None:
    """The id of the user's primary device that isn't signed out (None if there is none)."""
    result = await session.scalars(
        select(Device.id).where(
            Device.user_id == user_id, Device.role == "primary", Device.revoked_at.is_(None)
        )
    )
    return result.first()


async def device_with_status(
    session: AsyncSession, device_id: uuid.UUID
) -> tuple[Device, str] | None:
    """The device and its user's status (no lock), always read fresh from the database
    (populate_existing): refresh reads it after waiting for the user's lock."""
    result = await session.execute(
        select(Device, User.status)
        .join(User, User.id == Device.user_id)
        .where(Device.id == device_id)
        .execution_options(populate_existing=True)
    )
    row = result.first()
    return None if row is None else (row[0], row[1])


async def get_device(session: AsyncSession, device_id: uuid.UUID) -> Device | None:
    return await session.get(Device, device_id)


async def active_devices(session: AsyncSession, user_id: uuid.UUID) -> list[Device]:
    """The user's devices that aren't signed out, oldest first."""
    result = await session.scalars(
        select(Device)
        .where(Device.user_id == user_id, Device.revoked_at.is_(None))
        .order_by(Device.created_at)
    )
    return list(result.all())


async def active_device_ids(session: AsyncSession, user_id: uuid.UUID) -> list[uuid.UUID]:
    """The ids of the user's devices that aren't signed out, oldest first (as active_devices)."""
    result = await session.scalars(
        select(Device.id)
        .where(Device.user_id == user_id, Device.revoked_at.is_(None))
        .order_by(Device.created_at, Device.id)
    )
    return list(result.all())


async def device_user_id(session: AsyncSession, device_id: uuid.UUID) -> uuid.UUID | None:
    """Whose device this is (no lock). A device never changes owner, so this can be read before
    any lock is taken."""
    result = await session.scalars(select(Device.user_id).where(Device.id == device_id))
    return result.first()


async def revoke_device(
    session: AsyncSession, *, user_id: uuid.UUID, device_id: uuid.UUID, now: datetime
) -> bool:
    """Sign the user's device out; False if it already was, doesn't exist or isn't this user's.
    The only SQL that sets `revoked_at`. Call it through services/revocation.revoke_device,
    inside device_change(...) (top of this file)."""
    result = await session.execute(
        update(Device)
        .where(Device.id == device_id, Device.user_id == user_id, Device.revoked_at.is_(None))
        .values(revoked_at=now)
        .returning(Device.id)
    )
    return result.scalar_one_or_none() is not None


async def devices_revoked_since(
    session: AsyncSession, cutoff: datetime
) -> list[tuple[uuid.UUID, datetime]]:
    """(id, revoked_at) of every device signed out at or after `cutoff`."""
    result = await session.execute(
        select(Device.id, Device.revoked_at).where(Device.revoked_at >= cutoff)
    )
    return [(device_id, revoked_at) for device_id, revoked_at in result.all() if revoked_at]


async def delete_devices_revoked_before(session: AsyncSession, cutoff: datetime) -> int:
    result = cast(
        CursorResult[Any],
        await session.execute(delete(Device).where(Device.revoked_at < cutoff)),
    )
    return result.rowcount


# ---- the per-user device lock and device_cache_dirty (services/device_lists.py) ----

# pg_advisory_xact_lock(classid int, objid int): a lock on two numbers that no table row holds,
# released by Postgres at the end of the transaction (commit or rollback). `classid` says "a user's
# devices" (the migration lock in alembic/env.py uses the one-number form, a separate key space);
# `objid` is the last 32 bits of the user id, which in a UUIDv7 are random. Two users sharing those
# bits (1 in 4 billion) only wait for each other now and then: never wrong, just slower.
USER_DEVICES_LOCK_CLASS = 0x64657673  # "devs" in ASCII


def user_devices_lock_key(user_id: uuid.UUID) -> tuple[int, int]:
    return USER_DEVICES_LOCK_CLASS, int.from_bytes(user_id.bytes[-4:], "big", signed=True)


async def lock_user_devices(session: AsyncSession, user_id: uuid.UUID) -> None:
    """Wait for, then hold until the caller's transaction ends, the lock on this user's devices."""
    classid, objid = user_devices_lock_key(user_id)
    await session.execute(select(func.pg_advisory_xact_lock(classid, objid)))


async def mark_device_cache_dirty(session: AsyncSession, user_id: uuid.UUID) -> None:
    """Called by device_change. Only for an existing user: one deleted in the same transaction
    needs no row (its devices are gone, and the write step then deletes its key)."""
    user_is_there = exists().where(User.id == user_id)
    await session.execute(
        insert(DeviceCacheDirty)
        .from_select(["user_id"], select(literal(user_id)).where(user_is_there))
        .on_conflict_do_nothing()
    )


async def clear_device_cache_dirty(session: AsyncSession, user_id: uuid.UUID) -> None:
    await session.execute(delete(DeviceCacheDirty).where(DeviceCacheDirty.user_id == user_id))


async def device_cache_dirty_users(session: AsyncSession, limit: int) -> list[uuid.UUID]:
    """The users waiting longest for their device list to be rewritten (no lock)."""
    result = await session.scalars(
        select(DeviceCacheDirty.user_id).order_by(DeviceCacheDirty.created_at).limit(limit)
    )
    return list(result.all())


# ---- refresh_tokens ----


async def insert_refresh_token(
    session: AsyncSession, *, device_id: uuid.UUID, token_hash: bytes, expires_at: datetime
) -> RefreshToken:
    token = RefreshToken(device_id=device_id, token_hash=token_hash, expires_at=expires_at)
    session.add(token)
    await session.flush()
    return token


async def refresh_token_by_hash(session: AsyncSession, token_hash: bytes) -> RefreshToken | None:
    """Always read fresh from the database (populate_existing), also when the session already
    holds the row: called again after waiting for the user's lock, when it may have changed."""
    result = await session.scalars(
        select(RefreshToken)
        .where(RefreshToken.token_hash == token_hash)
        .execution_options(populate_existing=True)
    )
    return result.first()


async def live_refresh_tokens(session: AsyncSession, device_id: uuid.UUID) -> list[RefreshToken]:
    """The device's tokens that aren't discarded (the current one and the waiting ones), oldest
    first. Call holding the user's device lock."""
    result = await session.scalars(
        select(RefreshToken)
        .where(RefreshToken.device_id == device_id, RefreshToken.discarded_at.is_(None))
        .order_by(RefreshToken.id)
    )
    return list(result.all())


async def delete_old_refresh_tokens(
    session: AsyncSession, *, now: datetime, discarded_before: datetime
) -> int:
    """Expired tokens, and tokens discarded before the cutoff."""
    result = cast(
        CursorResult[Any],
        await session.execute(
            delete(RefreshToken).where(
                (RefreshToken.expires_at < now) | (RefreshToken.discarded_at < discarded_before)
            )
        ),
    )
    return result.rowcount

"""Refresh tokens (README.md, "Sessions"): POST /auth/token/refresh.

The app gets a refresh token at login and swaps it, about every 15 minutes, for a new one plus a new
access token. Every login creates a new device, so a device's tokens form one chain. Each token is
  waiting   (never used: the newest one handed out),
  current   (used; the app may retry with it if the reply got lost),
  discarded (replaced: using it again means someone holds a copy).

For a token T (the user's device lock is held, so refreshes of one device run one at a time):
  unknown, expired, device signed out -> InvalidRefreshToken
  T discarded                         -> theft: the device is signed out
  T waiting                           -> T becomes current; every other token of the device is
                                         discarded (the old current one, other waiting ones)
  T current                           -> the app never got the reply: one more waiting token

So a lost reply never logs anyone out (retry with the same token, after any delay), and replies
arriving out of order are fine (whichever new token the app uses first wins). A copied token gives
itself away as soon as the app and the copy have both been used.
"""

import logging
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy.ext.asyncio import AsyncSession

from auth_service.config import Settings
from auth_service.core.hashing import hash_secret, new_secret_token
from auth_service.core.metrics import REFRESHES
from auth_service.db import repos
from auth_service.services.device_lists import DeviceListCacheWriter, device_change
from auth_service.services.devices import AccountBlocked, LoggedIn
from auth_service.services.revocation import RevokedDevices, revoke_device
from auth_service.services.tokens import TokenIssuer

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class RefreshPolicy:
    ttl: timedelta  # each new token lives this long, so the session slides with use
    max_pending: int  # waiting tokens kept at once (retries); the oldest is discarded beyond

    @classmethod
    def from_settings(cls, s: Settings) -> RefreshPolicy:
        return cls(ttl=timedelta(days=s.refresh_token_ttl_days), max_pending=s.refresh_max_pending)


class InvalidRefreshToken(Exception):
    """The app must log in again. `reason` is for the logs only (the app gets one error code)."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


async def issue_refresh_token(
    session: AsyncSession, device_id: uuid.UUID, policy: RefreshPolicy, now: datetime
) -> str:
    """A new waiting token for the device; only its hash is stored. Caller commits."""
    token = new_secret_token()
    await repos.insert_refresh_token(
        session, device_id=device_id, token_hash=hash_secret(token), expires_at=now + policy.ttl
    )
    return token


@dataclass(frozen=True)
class _Rotated:
    """A successful refresh, decided under the lock: the new refresh token and the metric outcome
    ("rotated" or "retried")."""

    new_token: str
    outcome: str


class _Reused:
    """A replaced token was used again: the device was signed out. Raised as InvalidRefreshToken
    once device_change has committed the sign-out."""


async def refresh(
    *,
    refresh_token: str,
    session: AsyncSession,
    tokens: TokenIssuer,
    policy: RefreshPolicy,
    revoked: RevokedDevices,
    device_list_cache_writer: DeviceListCacheWriter,
    now: datetime,
) -> LoggedIn:
    token_hash = hash_secret(refresh_token)
    found = await repos.refresh_token_by_hash(session, token_hash)
    if found is None:
        await session.rollback()
        raise _log_and_count_rejection("unknown")
    device_id = found.device_id
    user_id = await repos.device_user_id(session, device_id)
    if user_id is None:
        await session.rollback()
        raise _log_and_count_rejection("unknown")

    # Every refresh runs under the user's lock (services/device_lists.py, one rule for everything
    # that touches a user's devices or refresh tokens): refreshes of one device take turns, on any
    # pod. A reuse signs the device out inside the block, which then commits and rewrites the
    # device list; a rejection raised inside rolls everything back.
    async with device_change(session, device_list_cache_writer, user_id):
        result = await _decide(session, token_hash, device_id, policy, revoked, now)

    log_ids = {"device_id": str(device_id), "user_id": str(user_id)}
    if isinstance(result, _Reused):
        log.warning("refresh token reused: device signed out", extra=log_ids)
        REFRESHES.labels("reused").inc()
        raise InvalidRefreshToken("reused")
    access_token, expires_in = tokens.issue(user_id=user_id, device_id=device_id)
    log.info("tokens refreshed", extra=log_ids)
    REFRESHES.labels(result.outcome).inc()
    return LoggedIn(user_id, device_id, access_token, expires_in, result.new_token)


async def _decide(
    session: AsyncSession,
    token_hash: bytes,
    device_id: uuid.UUID,
    policy: RefreshPolicy,
    revoked: RevokedDevices,
    now: datetime,
) -> _Rotated | _Reused:
    """The refresh itself, holding the user's lock: rotate or retry (returns _Rotated), sign the
    device out on reuse (returns _Reused), or raise. Never commits or rolls back (device_change
    does). Reads the device and the token again: a refresh that held the lock before us may have
    changed them."""
    current = await repos.device_with_status(session, device_id)
    found = await repos.refresh_token_by_hash(session, token_hash)
    if current is None or found is None:
        raise _log_and_count_rejection("unknown")
    device, user_status = current
    log_ids = {"device_id": str(device_id), "user_id": str(device.user_id)}

    if device.revoked_at is not None:
        raise _log_and_count_rejection("device_revoked", log_ids)
    if found.expires_at <= now:
        raise _log_and_count_rejection("expired", log_ids)
    if found.discarded_at is not None:
        # Someone used a replaced token: either a copy, or the real app holds the copy and the
        # thief went first. We can't tell which, so the device is signed out (both log in again).
        await revoke_device(
            session,
            revoked,
            user_id=device.user_id,
            device_id=device_id,
            now=now,
            reason="refresh_token_reused",
        )
        return _Reused()
    if user_status != "active":
        log.warning("refresh refused: account blocked", extra=log_ids)
        REFRESHES.labels("blocked").inc()
        raise AccountBlocked

    live = await repos.live_refresh_tokens(session, device_id)
    outcome = "rotated" if found.used_at is None else "retried"
    if found.used_at is None:
        # A waiting token: the app got it, so everything else of this device is dead now.
        found.used_at = now
        for other in live:
            if other.id != found.id:
                other.discarded_at = now
    else:
        # The current token again: the app never got (or never saved) the last reply. Hand out
        # one more waiting token, keeping the others usable (replies may arrive out of order).
        waiting = [t for t in live if t.used_at is None]
        for old in waiting[: max(0, len(waiting) - policy.max_pending + 1)]:
            old.discarded_at = now
        log.info("refresh retried with the current token", extra=log_ids)

    new_token = await issue_refresh_token(session, device_id, policy, now)
    device.last_seen_at = now
    return _Rotated(new_token, outcome)


def _log_and_count_rejection(
    reason: str, log_ids: dict[str, str] | None = None
) -> InvalidRefreshToken:
    """Log and count a rejection; returns the error for the caller to raise (inside
    device_change, which rolls back; before it, the caller rolls back first)."""
    log.info("refresh token rejected", extra={"reason": reason, **(log_ids or {})})
    REFRESHES.labels(reason).inc()
    return InvalidRefreshToken(reason)

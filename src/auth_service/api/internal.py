"""Endpoints for the other services, inside the cluster only (like /metrics: not under /auth, and
the ingress sends only /auth/* here). Hidden from the API docs.

Protection, the same for every endpoint here (check_internal_caller), in this order:
  X-Internal-Token  one of INTERNAL_API_TOKENS (compared in constant time; the setting is required,
                    so the endpoints are never open); missing or wrong -> 401. The header is never
                    logged, traced or counted.
  50 calls / s      per pod, ONE counter shared by all endpoints here, in memory
                    (INTERNAL_DEVICE_LOAD_MAX_PER_SECOND); beyond -> 429 with Retry-After: 1.
                    In memory on purpose: it matters most when Redis is down and every answer
                    must come from Postgres.
  A malformed user_id -> 422 invalid_request.

GET /internal/users/{user_id}/devices
    -> 200 {"device_ids": [...]}: the user's active devices, oldest first ([] when none)
    -> 404 {"error": "unknown_user"}: no such user; the key is deleted, never written as []
    chat-service calls it when `devices:<user_id>` is missing from the shared Redis
    (services/device_lists.py). It reads the list under the user's lock, writes the key (the same
    write step as after a device change) and returns the list, also when the Redis write fails.

GET /internal/users/{user_id}
    -> 200 {"user_id": "...", "status": "active" | "blocked"}
    -> 404 {"error": "unknown_user"}: no such user
    chat-service's "does this user exist?" check (create_conversation refuses unknown users).
    Reads Postgres only: no lock, no Redis. Later grows into "profile by id" (display_name, ...).
"""

import hmac
import time
import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Header, Request
from pydantic import BaseModel

from auth_service.api.deps import DbSession, DeviceListCacheWriterDep
from auth_service.api.errors import ApiError
from auth_service.config import get_settings
from auth_service.services.users import find_user

router = APIRouter(prefix="/internal", tags=["internal"], include_in_schema=False)


class PerSecondLimit:
    """At most `max_per_second` calls in each whole second (a fixed window: simple, and a burst of
    twice the limit across a second boundary is fine here). One per process, in app.state."""

    def __init__(self, max_per_second: int) -> None:
        self.max_per_second = max_per_second
        self._second = 0
        self._count = 0

    def allow(self) -> bool:
        second = int(time.monotonic())
        if second != self._second:
            self._second, self._count = second, 0
        if self._count >= self.max_per_second:
            return False
        self._count += 1
        return True


async def check_internal_caller(
    request: Request, x_internal_token: Annotated[str | None, Header()] = None
) -> None:
    """Authentication first, then the load limit (a stranger can't use up the limit).
    `async def` on purpose: FastAPI runs a plain `def` dependency on a worker thread, where two
    requests could race on the limit's counter; on the event loop they take turns."""
    tokens = get_settings().internal_api_tokens  # never empty (config.py)
    given = (x_internal_token or "").encode()
    matched = False
    for token in tokens:  # every entry is compared, so timing doesn't tell which one matched
        matched |= hmac.compare_digest(given, token.get_secret_value().encode())
    if not x_internal_token or not matched:
        raise ApiError(401, "unauthorized", "Missing or wrong internal token")
    limit: PerSecondLimit = request.app.state.internal_limit
    if not limit.allow():
        raise ApiError(
            429,
            "rate_limited",
            "Too many internal calls; try again shortly",
            headers={"Retry-After": "1"},
            extra={"retry_after_seconds": 1},
        )


InternalCaller = Depends(check_internal_caller)


class DeviceIdsOut(BaseModel):
    device_ids: list[uuid.UUID]


@router.get("/users/{user_id}/devices", dependencies=[InternalCaller])
async def user_devices(
    user_id: uuid.UUID, db: DbSession, writer: DeviceListCacheWriterDep
) -> DeviceIdsOut:
    device_ids, _ = await writer.write(db, user_id, "endpoint")
    if device_ids is None:
        raise ApiError(404, "unknown_user", "No user with this id")
    return DeviceIdsOut(device_ids=device_ids)


class UserOut(BaseModel):
    user_id: uuid.UUID
    status: str


@router.get("/users/{user_id}", dependencies=[InternalCaller])
async def user(user_id: uuid.UUID, db: DbSession) -> UserOut:
    """Does this user exist? (chat-service, before it creates a conversation.)"""
    found = await find_user(db, user_id)
    if found is None:
        raise ApiError(404, "unknown_user", "No user with this id")
    return UserOut(user_id=found.id, status=found.status)

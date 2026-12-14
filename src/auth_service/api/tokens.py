"""Session tokens (README.md, "API").

POST /auth/token/refresh {refresh_token}         -> new access + refresh tokens (rotation)
POST /auth/logout        (access token)          -> sign this device out (always 204)
"""

from datetime import UTC, datetime

from fastapi import APIRouter, Response
from pydantic import BaseModel, Field

from auth_service.api.deps import (
    DbSession,
    DeviceListCacheWriterDep,
    RevokedDep,
    SessionContextDep,
    TokenDevice,
)
from auth_service.api.errors import ApiError
from auth_service.api.schemas import LoggedInOut
from auth_service.services import devices, refresh

router = APIRouter(tags=["tokens"])


class RefreshIn(BaseModel):
    refresh_token: str = Field(max_length=100)


@router.post(
    "/token/refresh",
    responses={
        401: {"description": "invalid_refresh_token (log in again by SMS)"},
        403: {"description": "account_blocked"},
        503: {"description": "tokens_unavailable"},
    },
)
async def refresh_tokens(body: RefreshIn, db: DbSession, ctx: SessionContextDep) -> LoggedInOut:
    """Swap the refresh token for a new one plus a new access token. If the reply gets lost, send
    the same refresh token again: that's safe, after any delay."""
    try:
        result = await refresh.refresh(
            refresh_token=body.refresh_token,
            session=db,
            tokens=ctx.tokens,
            policy=ctx.refresh,
            revoked=ctx.revoked,
            device_list_cache_writer=ctx.device_list_cache_writer,
            now=datetime.now(UTC),
        )
    except refresh.InvalidRefreshToken as e:
        # One code for every reason (unknown, expired, reused, signed out): the app does the same
        # thing in each case. The reason is in our logs.
        raise ApiError(401, "invalid_refresh_token", "This session has ended; log in again") from e
    except devices.AccountBlocked as e:
        raise ApiError(403, "account_blocked", "This account is blocked") from e
    return LoggedInOut.from_result(result)


@router.post(
    "/logout",
    status_code=204,
    responses={401: {"description": "invalid_token"}, 503: {"description": "tokens_unavailable"}},
)
async def logout(
    me: TokenDevice,
    db: DbSession,
    revoked: RevokedDep,
    device_list_cache_writer: DeviceListCacheWriterDep,
) -> Response:
    """Sign this device out: its refresh tokens stop working at once, its access token at auth
    at once and at chat-service through the revoked list. Calling it again also answers 204."""
    await devices.log_out(
        db,
        user_id=me.user_id,  # from the verified token: no lookup needed
        device_id=me.device_id,
        revoked=revoked,
        device_list_cache_writer=device_list_cache_writer,
        now=datetime.now(UTC),
    )
    return Response(status_code=204)

"""App factory and lifecycle. Start with: uv run uvicorn auth_service.main:app --reload"""

import asyncio
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import timedelta

from fastapi import FastAPI
from redis.asyncio import Redis
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from auth_service.api import health, internal, metrics
from auth_service.api.errors import register_error_handlers
from auth_service.api.router import api_router
from auth_service.config import Settings, get_settings
from auth_service.core import tracing
from auth_service.core.background import stop_loops
from auth_service.core.logging import setup_logging
from auth_service.core.metrics import MetricsMiddleware
from auth_service.db.engine import Database
from auth_service.services.cleanup import Retention, cleanup_loop
from auth_service.services.device_lists import DeviceListCacheWriter
from auth_service.services.keys import make_signing_keys
from auth_service.services.revocation import RevokedDevices, resync_loop
from auth_service.services.sms import make_sms_sender

log = logging.getLogger(__name__)


def start_background_loops(app: FastAPI, settings: Settings) -> list[asyncio.Task[None]]:
    """The cleanup and resync loops (every pod runs both). Each stops after its current round once
    `app.state.stop_loops` is set (core/background.py). The tests replace this function: they
    call the rounds directly instead (tests/conftest.py)."""
    if app.state.db is None:
        log.warning("DATABASE_URL not set: database features are disabled")
        return []
    stop: asyncio.Event = app.state.stop_loops
    return [
        asyncio.create_task(cleanup_loop(app.state.db, Retention.from_settings(settings), stop)),
        asyncio.create_task(
            resync_loop(
                app.state.db,
                app.state.revoked,
                app.state.device_list_cache_writer,
                settings.revoked_sync_interval_seconds,
                stop,
            )
        ),
    ]


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Runs once per process: code before `yield` at startup, after `yield` at shutdown."""
    settings = get_settings()
    # Signing keys first: a broken JWT_PRIVATE_KEY raises here, so the pod never starts half-ready.
    app.state.keys = make_signing_keys(settings)
    app.state.db = None
    if settings.database_url:
        app.state.db = Database(
            settings.database_url, settings.db_pool_size, settings.db_max_overflow
        )
    # Before any Redis or httpx client is created (they are patched for the whole process).
    provider = app.state.tracer_provider
    if provider is not None:
        tracing.instrument_libraries(provider, app.state.db.engine if app.state.db else None)
    app.state.sms = make_sms_sender(settings)

    # Like the DB pool, the Redis clients connect lazily (on the first command). Short timeouts: a
    # dead Redis must turn into a quick 503 (or a skipped write), not a hanging request.
    app.state.redis = Redis.from_url(settings.redis_url, socket_timeout=1, socket_connect_timeout=1)
    # The Redis db shared with chat-service: revoked devices, device lists, sign-out pushes. Its
    # timeouts match the device-list write budget (DEVICE_LIST_WRITE_TIMEOUT_SECONDS, 200 ms): a
    # write step holds a database connection while it waits.
    shared_timeout = settings.device_list_write_timeout_seconds
    shared_redis = Redis.from_url(
        settings.shared_redis_url,
        socket_timeout=shared_timeout,
        socket_connect_timeout=shared_timeout,
    )
    app.state.revoked = RevokedDevices(
        shared_redis, timedelta(seconds=settings.revoked_key_ttl_seconds)
    )
    app.state.device_list_cache_writer = DeviceListCacheWriter(
        shared_redis, settings.device_list_write_timeout_seconds
    )
    app.state.internal_limit = internal.PerSecondLimit(settings.internal_device_load_max_per_second)
    if settings.otp_pepper is None:
        log.error("OTP_PEPPER not set: /auth/otp/request will answer 503")

    app.state.stop_loops = asyncio.Event()
    tasks = start_background_loops(app, settings)

    log.info("started", extra={"environment": settings.environment})
    yield

    # Let the loops finish their round (never cancelled mid-query), cancelled only after 5 s.
    await stop_loops(tasks, app.state.stop_loops)
    if app.state.sms is not None:
        await app.state.sms.aclose()  # e.g. the provider's HTTP connection pool
    await app.state.redis.aclose()
    await app.state.revoked.drain()  # revoked devices still being written to Redis
    await shared_redis.aclose()
    if app.state.db is not None:
        await app.state.db.dispose()
    if provider is not None:
        await tracing.shutdown(provider)  # send the spans still waiting
    log.info("stopped")


def create_app() -> FastAPI:
    settings = get_settings()
    setup_logging(settings.log_level, settings.service_name, settings.pod_name)
    dev = settings.environment == "dev"
    app = FastAPI(
        title="auth-service",
        version="0.1.0",
        lifespan=lifespan,
        # Interactive API docs only in development.
        docs_url="/auth/docs" if dev else None,
        redoc_url=None,
        openapi_url="/auth/openapi.json" if dev else None,
    )
    # The client's real IP (request.client.host) from X-Forwarded-For, trusting only the ingress.
    # HAProxy *appends* to a client-sent X-Forwarded-For, so the leftmost entry can be faked;
    # this takes the rightmost address that isn't a trusted proxy = the one HAProxy added.
    # (uvicorn's own --proxy-headers is turned off in the Dockerfile; this is the one place.)
    app.add_middleware(ProxyHeadersMiddleware, trusted_hosts=settings.trusted_proxies)
    app.add_middleware(MetricsMiddleware)  # request counts and timings, read at /metrics
    register_error_handlers(app)
    app.include_router(health.router)
    app.include_router(metrics.router)
    app.include_router(internal.router)  # not under /auth: inside the cluster only
    app.include_router(api_router)
    # Tracing (off without OTEL_EXPORTER_OTLP_ENDPOINT). The libraries are hooked in lifespan().
    app.state.tracer_provider = tracing.make_tracer_provider(settings)
    if app.state.tracer_provider is not None:
        tracing.instrument_app(app, app.state.tracer_provider)
    return app


app = create_app()

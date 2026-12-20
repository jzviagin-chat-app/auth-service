"""The app's Redis clients retry once on a dropped connection (core/redis_client.py). Real Redis."""

from collections.abc import AsyncIterator

import pytest
from redis.asyncio import Redis
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import TimeoutError as RedisTimeoutError

from auth_service.core.redis_client import make_redis
from tests.conftest import TEST_REDIS_URL, needs_redis


@pytest.fixture
async def killer() -> AsyncIterator[Redis]:
    """A second client, to kill another client's connection the way a Redis restart does."""
    assert TEST_REDIS_URL
    client = Redis.from_url(TEST_REDIS_URL)
    yield client
    await client.aclose()


async def drop_connection(client: Redis, killer: Redis) -> None:
    """Close the server side of `client`'s one pooled connection (only that one, by its id)."""
    connection_id = await client.client_id()
    assert await killer.client_kill_filter(_id=connection_id) == 1


@needs_redis
async def test_a_call_after_a_dropped_connection_succeeds(killer: Redis) -> None:
    assert TEST_REDIS_URL
    client = make_redis(TEST_REDIS_URL, timeout_seconds=1)
    try:
        await drop_connection(client, killer)
        assert await client.ping()
    finally:
        await client.aclose()


@needs_redis
async def test_without_the_retry_that_call_fails(killer: Redis) -> None:
    # Proves the test above really hits the dropped connection: redis-py's default client fails.
    assert TEST_REDIS_URL
    client = Redis.from_url(TEST_REDIS_URL)
    try:
        await drop_connection(client, killer)
        with pytest.raises(RedisConnectionError):
            await client.ping()
    finally:
        await client.aclose()


def test_timeouts_are_not_retried() -> None:
    # A timed-out command may have run on the server (e.g. the rate-limit INCR): never resent.
    client = make_redis("redis://localhost:6379/15", timeout_seconds=1)  # connects lazily: no I/O
    retry = client.get_retry()
    assert retry is not None
    assert retry.get_retries() == 1
    assert issubclass(RedisConnectionError, retry._supported_errors)
    assert not issubclass(RedisTimeoutError, retry._supported_errors)
    assert not issubclass(TimeoutError, retry._supported_errors)

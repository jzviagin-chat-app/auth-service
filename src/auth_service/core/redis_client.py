"""Redis clients for the app (both: rate limits and the db shared with chat-service).

Why the retry: redis-py's `Redis.from_url` gives its connections no retry. After a Redis restart
the pool still holds connections to the old server, so the first command on each fails with
"Connection closed by server" (a 503 on otp/request, a revoked-key write delayed a minute). One
immediate retry on a fresh connection fixes that.

Only ConnectionError is retried, never TimeoutError (redis-py's default retries both): a command
that timed out may still have run on the server (e.g. the rate-limit script's INCR), and the
shared client's 200 ms budget must not double.
"""

from redis.asyncio import Redis
from redis.asyncio.retry import Retry
from redis.backoff import NoBackoff
from redis.exceptions import ConnectionError as RedisConnectionError


def make_redis(url: str, timeout_seconds: float) -> Redis:
    """A lazily connecting client (nothing is sent until the first command)."""
    return Redis.from_url(
        url,
        socket_timeout=timeout_seconds,
        socket_connect_timeout=timeout_seconds,
        retry=Retry(NoBackoff(), retries=1, supported_errors=(RedisConnectionError,)),
    )

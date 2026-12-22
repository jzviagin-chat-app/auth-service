"""Settings, read from environment variables (and from a local `.env` file in development).

Every field maps to an env var with the same name in upper case: `database_url` <- DATABASE_URL.
Pydantic validates the types at startup, so a bad value fails fast instead of mid-request.
"""

import re
from functools import lru_cache
from typing import Annotated, Literal

from pydantic import (
    Field,
    PositiveFloat,
    PositiveInt,
    SecretStr,
    StringConstraints,
    ValidationError,
    field_validator,
)
from pydantic_settings import BaseSettings, SettingsConfigDict, SettingsError

# A Redis URL: redis:// or rediss:// (TLS) and something after it. An empty value is refused here,
# with a message naming the variable, instead of failing later inside redis-py.
RedisUrl = Annotated[str, StringConstraints(pattern=r"^rediss?://.+")]

# ---- SMS providers: one settings block per provider, each with its own env var prefix ----
#
# Plain values (sender, cap, timeout) have their defaults here: changing them is an auth-service
# release. Secret fields only *point to* an env var, which Kubernetes fills from a sealed Secret
# (chat-infra); the comment on each secret field names that Secret. No secret values in code.


class FakeSmsSettings(BaseSettings):
    """Provider "fake": sends nothing, costs nothing (development, tests, CI). Env: FAKE_SMS_*."""

    model_config = SettingsConfigDict(env_prefix="FAKE_SMS_", env_file=".env", extra="ignore")

    daily_cap: PositiveInt = 100  # FAKE_SMS_DAILY_CAP


class GlobalSmsSettings(BaseSettings):
    """Provider "globalsms": Global SMS (itnewsletter.co.il). Env: GLOBALSMS_*."""

    model_config = SettingsConfigDict(env_prefix="GLOBALSMS_", env_file=".env", extra="ignore")

    # GLOBALSMS_API_KEY <- sealed Secret "auth-sms" (k8s/auth.yaml in chat-infra).
    api_key: SecretStr | None = None
    # "sapi" is their host without an IP allow-list (Global SMS's advice, verified 2026-10-26).
    base_url: str = "https://sapi.itnewsletter.co.il"
    # Sender shown to recipients: pre-approved in the Global SMS account (max 11 characters).
    originator: str | None = Field(default="ZviaginChat", max_length=11)
    daily_cap: PositiveInt = 100  # GLOBALSMS_DAILY_CAP
    timeout_seconds: PositiveFloat = 5  # the whole request, so a slow provider can't hang requests


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    service_name: str = "auth-service"
    # "prod" by default, so a forgotten setting never exposes dev-only features (like /auth/docs).
    environment: Literal["dev", "prod"] = "prod"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    pod_name: str = "local"  # set by Kubernetes (k8s/auth.yaml)
    # Where traces go (core/tracing.py): http://alloy.observability.svc:4317 in the cluster (OTLP
    # over gRPC). The standard OpenTelemetry variable name. Unset -> no tracing.
    otel_exporter_otlp_endpoint: str | None = None

    # postgresql://user:password@host:5432/db (the Secret "auth-db" provides it in the cluster).
    # Optional until the first handler needs the database.
    database_url: str | None = None
    db_pool_size: int = 5
    db_max_overflow: int = 5

    # Addresses allowed to tell us the client's IP in X-Forwarded-For: only the HAProxy ingress,
    # which runs inside the k3s pod network. Anyone else's X-Forwarded-For is ignored.
    # As an env var it is JSON: TRUSTED_PROXIES='["10.42.0.0/16"]'
    trusted_proxies: list[str] = ["10.42.0.0/16"]

    # REQUIRED. redis://redis:6379/1 in the cluster (db 1 is auth's; chat uses db 0). Holds the
    # per-phone / per-IP rate-limit counters. Unreachable -> /auth/otp/request answers 503
    # (fail closed: no codes without limits).
    redis_url: RedisUrl

    # Secret key mixed into every OTP hash (Secret "auth-otp"). SecretStr hides it from repr/logs.
    # Unset -> /auth/otp/request answers 503.
    otp_pepper: SecretStr | None = None
    otp_ttl_seconds: PositiveInt = 300  # a code is valid for 5 minutes
    otp_resend_cooldown_seconds: PositiveInt = 60
    otp_phone_max_per_hour: PositiveInt = 5
    otp_phone_max_per_day: PositiveInt = 10
    # Per IP: generous, because mobile carriers put many users behind one IP (carrier-grade NAT).
    otp_ip_max_per_hour: PositiveInt = 30
    otp_ip_max_per_day: PositiveInt = 200
    otp_retention_hours: PositiveInt = 24  # older otp_challenges rows are deleted
    otp_cleanup_interval_seconds: PositiveInt = 3600  # how often the cleanup job runs
    device_retention_days: PositiveInt = 30  # revoked devices are deleted after this

    # ---- access tokens (JWT signed with Ed25519 / "EdDSA") ----
    # PEM of the private key that signs access tokens. JWT_PRIVATE_KEY <- sealed Secret "auth-jwt".
    # Unset: prod issues no tokens (503); ENVIRONMENT=dev uses a throwaway key made at startup.
    jwt_private_key: SecretStr | None = None
    # PEM of the previous public key, only during a key rotation (JWT_PREVIOUS_PUBLIC_KEY, same
    # Secret): tokens signed with the old key stay valid until they expire.
    jwt_previous_public_key: str | None = None
    jwt_issuer: str = "auth-service"  # the "iss" claim; consumers check it
    access_token_ttl_seconds: PositiveInt = 900  # 15 minutes

    # ---- refresh tokens (opaque, SHA-256 stored, one line per device) ----
    refresh_token_ttl_days: PositiveInt = (
        60  # from the last refresh: an active user stays logged in
    )
    # Tokens issued for retries (lost replies) that may wait unused at the same time; beyond that
    # the oldest is discarded.
    refresh_max_pending: PositiveInt = 5
    # Replaced tokens are kept this long, so a copy used later still signs the device out (theft);
    # after that it is deleted and just gets 401.
    refresh_replaced_retention_days: PositiveInt = 7

    # ---- revoked devices, published for chat-service (services/revocation.py) ----
    # REQUIRED. redis://redis:6379/2 in the cluster: the Redis db shared by the services (auth's own
    # keys stay in REDIS_URL's db 1): revoked devices, device lists, sign-out pushes.
    shared_redis_url: RedisUrl
    # A revoked device's key lives this long after the revocation: longer than any access token of
    # it can (15 min + 30 s verify leeway + margin), so chat-service never accepts one by mistake.
    revoked_key_ttl_seconds: PositiveInt = 1020
    revoked_sync_interval_seconds: PositiveInt = 60  # how often every pod rewrites recent keys

    # ---- device lists for chat-service (services/device_lists.py, api/internal.py) ----
    # The write step after a device change waits at most this long for Redis (then the loop takes
    # over); the reply waits for it, holding a database connection.
    device_list_write_timeout_seconds: PositiveFloat = 0.2
    # REQUIRED, at least one. Passwords chat-service sends in X-Internal-Token to
    # the /internal/* endpoints (JSON list; Secret in the cluster). A list so a password
    # can be rotated: add the new one, switch chat-service, remove the old one.
    internal_api_tokens: list[SecretStr] = Field(min_length=1)
    # Calls per second per pod to all /internal/* endpoints together (one counter); beyond: 429.
    # Kept in memory on purpose: it matters most when Redis is down and every answer must come
    # from Postgres.
    internal_device_load_max_per_second: PositiveInt = 50

    # Which SMS provider sends the codes. Each one has its own settings block (above).
    sms_provider: Literal["fake", "globalsms"] = "fake"
    fake_sms: FakeSmsSettings = Field(default_factory=FakeSmsSettings)
    globalsms: GlobalSmsSettings = Field(default_factory=GlobalSmsSettings)

    @field_validator("internal_api_tokens")
    @classmethod
    def _no_empty_internal_tokens(cls, tokens: list[SecretStr]) -> list[SecretStr]:
        if any(not t.get_secret_value() for t in tokens):
            raise ValueError("INTERNAL_API_TOKENS entries must not be empty")
        return tokens

    @property
    def sms_daily_cap(self) -> int:
        """Global money guard: max SMS per UTC day, all pods together (counted in Postgres).
        The active provider's cap; the count itself is shared (one row per day)."""
        match self.sms_provider:
            case "fake":
                return self.fake_sms.daily_cap
            case "globalsms":
                return self.globalsms.daily_cap


class MissingSettings(RuntimeError):
    """Raised at startup when a required setting is missing or invalid: auth refuses to start."""


@lru_cache
def get_settings() -> Settings:
    """One Settings object per process (read once, reused everywhere). Missing or invalid
    settings stop the process with a short message naming the env vars, and never their values
    (Pydantic's own message would print them, e.g. a token list)."""
    try:
        return Settings()
    except ValidationError as e:
        problems = sorted(
            {f"{'.'.join(str(p) for p in err['loc']).upper()} ({err['msg']})" for err in e.errors()}
        )
        raise MissingSettings("Missing or invalid settings: " + "; ".join(problems)) from None
    except SettingsError as e:
        # A list setting that isn't valid JSON (e.g. INTERNAL_API_TOKENS). The message names the
        # field; the cause holds the raw value, so it is dropped (`from None`).
        found = re.search(r'field "(\w+)"', str(e))
        name = found.group(1).upper() if found else "a list setting"
        raise MissingSettings(
            f"Missing or invalid settings: {name} (not a valid JSON list)"
        ) from None


class MigrationSettings(BaseSettings):
    """Only what `alembic` needs (alembic/env.py): the `migrate` init container must run without
    the app's other settings (Redis, internal tokens)."""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    database_url: str | None = None

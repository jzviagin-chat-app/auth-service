# auth-service — Claude Code context

Phone-number signup/login with SMS codes, devices, and the tokens every other service trusts.
Part of the chat system in GitHub org `jzviagin-chat-app`; the **system design lives in chat-infra** and is
kept in `.context/chat-infra/` by the SessionStart hook (`.claude/hooks/load-design.sh`).

## System design (shared, loaded from chat-infra)
@.context/chat-infra/docs/ARCHITECTURE.md
@.context/chat-infra/docs/PLAN.md

## This service (architecture, API, data model, security rules)
@README.md

## Working with the owner
- The owner is learning Python (coming from Node.js): explain the why, with Node equivalents and trade-offs.
  **Don't guess** facts or UI; say when unsure. One step at a time; do only what was asked; explain a step
  before building it.
- `main` is protected (PRs only, admins included): work on a branch, open a PR; the owner merges.
- Commands for the owner: root-anchored (`cd "$(git rev-parse --show-toplevel)"`) and say which machine.

## Rules for this repo
- Async everywhere: inside `async def` only async libraries (SQLAlchemy async/asyncpg, httpx, redis.asyncio);
  blocking or CPU-heavy work via `asyncio.to_thread`. Layers: `api/` → `services/` → `db/`, never upwards.
- Before every commit run: `uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest`
  (database tests need `TEST_DATABASE_URL`, see README).
- Schema changes: edit `db/models.py`, then `uv run alembic revision --autogenerate -m "..." --rev-id 000N`,
  review the generated file. Never edit a migration that is already deployed. Migrations must work with the
  previous app version still running (rolling deploys).
- One entry point per kind of change: whatever must always go with a change (a lock, a dirty mark, a cache
  write, a Redis publish) is done by the one function that makes the change, never repeated at each call
  site. Today: devices change only inside `async with device_change(...)` (services/device_lists.py: lock,
  dirty mark, commit, Redis write). A runtime hook on every SQL statement (`db/device_writes.py`) refuses
  any write to the `devices` table (or delete of `users`) outside that block and records, inside it, whether
  the list changed. A device is signed out only by `services/revocation.revoke_device`. A new kind of
  change gets its own single entry point, with a test that the side effects can't be skipped.
- Never log OTP codes, tokens or full phone numbers. Secrets only from env vars (Kubernetes Secrets).
- Deploys: merging to `main` builds the image and opens a "Deploy auth-service" PR in chat-infra.
  Changes to `k8s/auth.yaml` (env vars, init containers) are chat-infra PRs.

## E2E
No automated e2e suite yet. `uv run pytest` already calls the app in-process against real Postgres + Redis
(integration tests); e2e here means the running service over HTTP, the way the app calls it (Mac):
```bash
cd "$(git rev-parse --show-toplevel)"
cp -n .env.example .env                 # ENVIRONMENT=dev, SMS_PROVIDER=fake, local Postgres/Redis
docker compose up -d                    # Postgres :5432, Redis :6379
uv run alembic upgrade head
uv run uvicorn auth_service.main:app --port 8001 > /tmp/auth-e2e.log 2>&1 &   # 8000 may be the owner's
curl -s -X POST localhost:8001/auth/otp/request -H 'content-type: application/json' \
  -d '{"phone":"+972509999001"}'
grep '"fake sms' /tmp/auth-e2e.log | tail -1   # dev only: the fake sender logs the code
curl -s -X POST localhost:8001/auth/otp/verify -H 'content-type: application/json' \
  -d '{"phone":"+972509999001","code":"<code>","device":{"platform":"android"}}'
pkill -f 'uvicorn auth_service.main:app --port 8001'
```
Then `register`, `token/refresh`, `devices`, `logout` with the returned tokens (API: README §8). Use a new
`+97250999XXXX` number per test (rate limits); `docker compose exec redis redis-cli -n 0 flushdb` resets them.
Failure cases: `docker compose stop redis` (otp/request → 503), `FAKE_SMS_DAILY_CAP=1` (→ 503 + Retry-After).

## Keeping the design current
If a change affects another service, a contract (tokens, claims, JWKS, API conventions), a database, the infra
or a decision in PLAN.md, update `.context/chat-infra/docs/ARCHITECTURE.md` / `PLAN.md` on a branch there
(with a change-log row) and tell the owner how to push it. Run `/sync-design` before finishing a task.

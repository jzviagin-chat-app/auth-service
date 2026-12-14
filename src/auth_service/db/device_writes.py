"""The rule "the devices table changes only inside device_change(...)", checked on every SQL
statement this app sends to Postgres (services/device_lists.py has device_change itself).

Why on the SQL and not on our functions: whatever code produces a write (an ORM object added,
deleted or changed, a Core insert/update/delete, raw `text(...)`, bulk mappings, a user deleted with
its devices cascading after it), it ends up as one SQL string sent to Postgres. A SQLAlchemy event,
`before_cursor_execute`, sees each of those strings just before it goes out (≈ a query hook on a
`pg` pool in Node). So the check needs no list of functions and can't be walked around.

How it works:
  - device_change opens a **scope** on the connection of its transaction (`open_scope`): a small
    object in `conn.info`, a dict SQLAlchemy keeps per connection for our own use. The scope ends
    by itself when that transaction commits or rolls back (the connection's `commit` / `rollback`
    events; a savepoint doesn't end it), and when the connection goes back to the pool.
  - For every statement, `classify` says what it does to the devices table:
      None       it doesn't write devices (nor delete users)
      "cleanup"  deletes devices signed out before a time (`DELETE FROM devices WHERE revoked_at <
                 $1`, the cleanup job): those rows are already out of every list, so it is
                 allowed anywhere and changes nothing
      "touch"    an UPDATE of columns that don't change the list (e.g. `last_seen_at` on every
                 token refresh): allowed inside a scope, changes nothing
      "change"   anything else: an INSERT, a DELETE or TRUNCATE (devices, or users, which Postgres
                 cascades to their devices), MERGE, COPY, an UPDATE of `id` / `user_id` /
                 `revoked_at` / `created_at` (they decide which ids are listed, and in what order),
                 or an UPDATE the check can't read with certainty (it then assumes the worst)
  - Outside a scope, anything but None and "cleanup" raises DeviceWriteOutsideDeviceChange before
    the statement is sent (`before_cursor_execute`): nothing is written. Inside a scope, a "change"
    that touched at least one row (`after_cursor_execute`, the row count Postgres reports) sets
    `scope.changed`; device_change then marks the user dirty and rewrites the Redis key. A block
    with no such statement (a normal refresh, a logout of a device already signed out) touches no
    Redis.

Installed on the app's engine (db/engine.py), so it applies in production and in every test that
uses the app's database. Migrations use their own engine (alembic/env.py), not this one.

Known limits: SQL that writes devices without saying so in its text (a DO block, a stored function;
none exist) isn't seen. "One block, one user" is a convention: the check can't tell whose rows a
statement touches, so code in a device_change block changes only that block's user's devices.
"""

import re
from dataclasses import dataclass
from typing import Any, Literal

from sqlalchemy import Connection, Engine, event
from sqlalchemy.ext.asyncio import AsyncSession

SCOPE = "device_change_scope"  # our key in conn.info

# Columns whose change changes a user's list of active device ids (or its order).
LIST_COLUMNS = frozenset({"id", "user_id", "revoked_at", "created_at"})

Kind = Literal["cleanup", "touch", "change"]


class DeviceWriteOutsideDeviceChange(RuntimeError):
    """A statement would write the devices table (or delete users) outside device_change(...)."""


@dataclass
class DeviceChangeScope:
    changed: bool = False  # a "change" statement ran in this transaction (even in a savepoint)


# ---- reading a statement ----


def _table(name: str) -> str:
    """`devices`, `"devices"`, `public.devices`, `"public"."devices"`, not `devices_x`."""
    return rf'(?:"?public"?\s*\.\s*)?"?{name}"?(?![\w"])'


DEVICES = _table("devices")
USERS = _table("users")
_COMMENTS = re.compile(r"/\*.*?\*/|--[^\n]*", re.DOTALL)
_ALWAYS_CHANGE = [
    re.compile(rf"\binsert\s+into\s+{DEVICES}", re.IGNORECASE),
    re.compile(rf"\bdelete\s+from\s+(?:only\s+)?(?:{DEVICES}|{USERS})", re.IGNORECASE),
    re.compile(rf"\bmerge\s+into\s+{DEVICES}", re.IGNORECASE),
    re.compile(rf"\bcopy\s+{DEVICES}", re.IGNORECASE),
    re.compile(r"\btruncate\b[^;]*\b(?:devices|users)\b", re.IGNORECASE),
]
_UPDATE = re.compile(rf"\bupdate\s+(?:only\s+)?{DEVICES}", re.IGNORECASE)
_ALIAS_THEN_SET = re.compile(r"^(?:\s+(?:as\s+)?\w+)?\s+set\b", re.IGNORECASE)
_SET_CLAUSE_END = re.compile(r"\b(?:where|returning|from)\b|;", re.IGNORECASE)
_ASSIGNMENT = re.compile(r'^\s*"?(\w+)"?\s*=(?!=)')
_PARAMETER = r"(?:\$\d+|%\(\w+\)s|\?|:\w+)(?:\s*::\s*[\w ]+)?"
_CLEANUP = re.compile(
    rf"^\s*delete\s+from\s+{DEVICES}\s+where\s+(?:{DEVICES}\s*\.\s*)?\"?revoked_at\"?\s*<=?\s*"
    rf"{_PARAMETER}\s*$",
    re.IGNORECASE,
)


def classify(statement: str) -> Kind | None:
    """What this SQL does to the devices table (see the top of this file)."""
    lowered = statement.lower()
    if "devices" not in lowered and "users" not in lowered:
        return None  # the common case, answered without a regular expression
    sql = _COMMENTS.sub(" ", statement)
    if _CLEANUP.match(sql):
        return "cleanup"
    if any(pattern.search(sql) for pattern in _ALWAYS_CHANGE):
        return "change"
    updates = list(_UPDATE.finditer(sql))
    if not updates:
        return None
    for update in updates:
        set_keyword = _ALIAS_THEN_SET.match(sql[update.end() :])
        if set_keyword is None:
            return "change"  # an UPDATE of devices we can't read: assume the worst
        rest = sql[update.end() + set_keyword.end() :]
        end = _SET_CLAUSE_END.search(rest)
        clause = rest[: end.start()] if end else rest
        # Parentheses or a subquery: the clause may not end where we think (a subquery's FROM
        # looks like the end of the SET list), so we can't read it: assume the worst.
        if "(" in clause or re.search(r"\bselect\b", clause, re.IGNORECASE):
            return "change"
        # "a = $1, b = $2": every part must be a plain assignment to a column that doesn't
        # change the list; a part we can't read counts as a change.
        for part in clause.split(","):
            assigned = _ASSIGNMENT.match(part)
            if assigned is None or assigned.group(1).lower() in LIST_COLUMNS:
                return "change"
    return "touch"


# ---- the hook ----


def install(engine: Engine) -> None:
    """Attach the check to an engine (the sync engine underneath the app's AsyncEngine), before
    its first connection is made."""
    event.listen(engine, "before_cursor_execute", _check_statement)
    event.listen(engine, "after_cursor_execute", _record_change)
    event.listen(engine, "commit", _end_scope)
    event.listen(engine, "rollback", _end_scope)
    event.listen(engine, "checkin", _end_scope_on_checkin)


def _check_statement(
    conn: Connection,
    cursor: Any,
    statement: str,
    parameters: Any,
    context: Any,
    executemany: bool,
) -> None:
    kind = classify(statement)
    if kind is None or kind == "cleanup":
        return
    if conn.info.get(SCOPE) is None:  # refused before it is sent, even if it would match no row
        raise DeviceWriteOutsideDeviceChange(
            "the devices table may only change inside `async with device_change(...)` "
            "(services/device_lists.py); deleting users too, since it deletes their devices"
        )


def _record_change(
    conn: Connection,
    cursor: Any,
    statement: str,
    parameters: Any,
    context: Any,
    executemany: bool,
) -> None:
    """After a statement ran inside a scope: a "change" that touched rows changes the list. An
    UPDATE that matched nothing (logout of a device already signed out) doesn't; when Postgres
    doesn't say how many rows (-1: bulk executemany, TRUNCATE, COPY), assume it did."""
    scope: DeviceChangeScope | None = conn.info.get(SCOPE)
    if scope is not None and cursor.rowcount != 0 and classify(statement) == "change":
        scope.changed = True


def _end_scope(conn: Connection) -> None:
    conn.info.pop(SCOPE, None)


def _end_scope_on_checkin(dbapi_connection: Any, connection_record: Any) -> None:
    connection_record.info.pop(SCOPE, None)  # the same dict as conn.info


# ---- used by device_change ----


async def open_scope(session: AsyncSession) -> DeviceChangeScope:
    """Start allowing (and recording) device writes in the session's current transaction."""
    connection = await session.connection()
    scope = DeviceChangeScope()
    connection.info[SCOPE] = scope
    return scope


async def scope_is_open(session: AsyncSession, scope: DeviceChangeScope) -> bool:
    """Whether `scope` still covers the session's transaction (a commit or rollback inside the
    block would have ended it)."""
    connection = await session.connection()
    return connection.info.get(SCOPE) is scope

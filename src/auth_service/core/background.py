"""Background loops (cleanup, resync): how they wait between rounds and how they stop.

At shutdown (a rolling deploy) we must not cancel a loop in the middle of a round: a task cancelled
while it waits for Postgres can leave its connection inside an open transaction, still holding
locks. So shutdown only raises a flag (an asyncio.Event, like an AbortController in Node); each
loop finishes the round it is in, sees the flag and returns. A loop asleep between rounds wakes up
at once. Only a loop still busy after STOP_TIMEOUT_SECONDS is cancelled.
"""

import asyncio
import contextlib
import logging

log = logging.getLogger(__name__)

STOP_TIMEOUT_SECONDS = 5.0  # all loops together


async def sleep_unless_stopped(stop: asyncio.Event, seconds: float) -> None:
    """Sleep `seconds`, or less if `stop` is set meanwhile."""
    with contextlib.suppress(TimeoutError):
        await asyncio.wait_for(stop.wait(), seconds)


async def stop_loops(
    tasks: list[asyncio.Task[None]],
    stop: asyncio.Event,
    timeout_seconds: float = STOP_TIMEOUT_SECONDS,
) -> None:
    """Ask the loops to stop, wait up to `timeout_seconds` for them, then cancel the rest."""
    stop.set()
    if not tasks:
        return
    _, still_running = await asyncio.wait(tasks, timeout=timeout_seconds)
    for task in still_running:
        log.warning("background loop did not stop in time; cancelled")
        task.cancel()
    for task in tasks:
        with contextlib.suppress(asyncio.CancelledError):
            await task

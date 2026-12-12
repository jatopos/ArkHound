"""Zero-strategy deterministic watchdog (inspired by sapper-v2).

Keeps long-horizon unattended runs (120h audit / timed competition) resilient
without injecting LLM reasoning into infrastructure supervision.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable

from .state_db import StateDB

logger = logging.getLogger(__name__)


class ZeroStrategyWatchdog:
    """Supervises an async controller coroutine with bounded retries and checkpoints."""

    def __init__(
        self,
        db: StateDB,
        *,
        max_restarts: int = 20,
        base_backoff_s: float = 3.0,
        max_backoff_s: float = 60.0,
    ) -> None:
        self.db = db
        self.max_restarts = max_restarts
        self.base_backoff_s = base_backoff_s
        self.max_backoff_s = max_backoff_s

    async def supervise(
        self,
        name: str,
        coro_factory: Callable[[], Awaitable[None]],
    ) -> None:
        restarts = 0
        while True:
            started_at = time.time()
            self.db.save_checkpoint(
                f"watchdog:{name}",
                {"state": "RUNNING", "restarts": restarts, "started_at": started_at},
            )
            try:
                await coro_factory()
                self.db.save_checkpoint(
                    f"watchdog:{name}",
                    {"state": "COMPLETED", "restarts": restarts, "finished_at": time.time()},
                )
                return
            except asyncio.CancelledError:
                self.db.save_checkpoint(
                    f"watchdog:{name}",
                    {"state": "CANCELLED", "restarts": restarts, "stopped_at": time.time()},
                )
                raise
            except Exception as exc:  # noqa: BLE001
                restarts += 1
                runtime_s = time.time() - started_at
                if runtime_s > 300:
                    # Reset consecutive crash backoff if task ran stably for >5 minutes
                    backoff = self.base_backoff_s
                else:
                    backoff = min(self.max_backoff_s, self.base_backoff_s * (2 ** min(restarts, 5)))

                logger.exception(
                    "Watchdog caught unhandled error in %s (restart %d/%d): %s",
                    name,
                    restarts,
                    self.max_restarts,
                    exc,
                )
                self.db.save_checkpoint(
                    f"watchdog:{name}",
                    {
                        "state": "RESTARTING",
                        "restarts": restarts,
                        "last_error": repr(exc),
                        "backoff_s": backoff,
                    },
                )
                if restarts > self.max_restarts:
                    logger.error("Watchdog exceeded max_restarts (%d) for %s; aborting.", self.max_restarts, name)
                    raise
                await asyncio.sleep(backoff)

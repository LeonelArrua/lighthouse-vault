"""Asyncio job scheduler with global concurrency, per-group (hypervisor) limits, and per-host locking."""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from typing import Callable, TypeVar

T = TypeVar("T")


@dataclass
class ScheduledJobOutcome:
    host_id: str
    group_id: str
    started_mono: float
    finished_mono: float
    result: object | None = None
    error: str | None = None


class BackupScheduler:
    """Bounded concurrency scheduler preventing central and hypervisor saturation."""

    def __init__(self, max_concurrent_jobs: int = 4, max_per_group: int = 2) -> None:
        self.global_sem = asyncio.Semaphore(max_concurrent_jobs)
        self.max_per_group = max_per_group
        self._group_sems: dict[str, asyncio.Semaphore] = {}
        self._host_locks: dict[str, asyncio.Lock] = {}

    def _get_group_sem(self, group_id: str) -> asyncio.Semaphore:
        if group_id not in self._group_sems:
            self._group_sems[group_id] = asyncio.Semaphore(self.max_per_group)
        return self._group_sems[group_id]

    def _get_host_lock(self, host_id: str) -> asyncio.Lock:
        if host_id not in self._host_locks:
            self._host_locks[host_id] = asyncio.Lock()
        return self._host_locks[host_id]

    async def run_one(
        self,
        host_id: str,
        group_id: str,
        fn: Callable[[], T],
    ) -> ScheduledJobOutcome:
        host_lock = self._get_host_lock(host_id)
        group_sem = self._get_group_sem(group_id)

        async with host_lock:
            async with group_sem:
                async with self.global_sem:
                    started = time.monotonic()
                    try:
                        res = await asyncio.to_thread(fn)
                        finished = time.monotonic()
                        return ScheduledJobOutcome(
                            host_id=host_id,
                            group_id=group_id,
                            started_mono=started,
                            finished_mono=finished,
                            result=res,
                        )
                    except Exception as exc:  # noqa: BLE001
                        finished = time.monotonic()
                        return ScheduledJobOutcome(
                            host_id=host_id,
                            group_id=group_id,
                            started_mono=started,
                            finished_mono=finished,
                            error=str(exc),
                        )

    async def run_batch(
        self,
        jobs: list[tuple[str, str, Callable[[], T]]],
    ) -> list[ScheduledJobOutcome]:
        tasks = [
            asyncio.create_task(self.run_one(host_id, group_id, fn))
            for host_id, group_id, fn in jobs
        ]
        return await asyncio.gather(*tasks)

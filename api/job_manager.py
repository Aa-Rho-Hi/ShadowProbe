"""Background job execution for the ShadowProbe UI."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, UTC
import threading
import traceback
from typing import Any, Callable
from uuid import uuid4


@dataclass(slots=True)
class ScanJob:
    """State container for a running or completed scan."""

    job_id: str
    status: str
    repository_url: str
    created_at: str
    updated_at: str
    progress: int = 0
    stage: str = "queued"
    message: str = "Waiting to start."
    result: dict[str, Any] | None = None
    error: str | None = None
    events: list[dict[str, Any]] = field(default_factory=list)


class JobManager:
    """Executes scans in background threads and exposes their state."""

    def __init__(self, max_workers: int = 2) -> None:
        self._executor = ThreadPoolExecutor(max_workers=max_workers)
        self._jobs: dict[str, ScanJob] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _now() -> str:
        return datetime.now(UTC).isoformat()

    def create_job(self, repository_url: str) -> ScanJob:
        job = ScanJob(
            job_id=uuid4().hex,
            status="queued",
            repository_url=repository_url,
            created_at=self._now(),
            updated_at=self._now(),
        )
        with self._lock:
            self._jobs[job.job_id] = job
        return job

    def get_job(self, job_id: str) -> ScanJob | None:
        with self._lock:
            return self._jobs.get(job_id)

    def submit(self, job: ScanJob, task: Callable[[Callable[..., None]], dict[str, Any]]) -> None:
        self._executor.submit(self._run_job, job.job_id, task)

    def _update_job(self, job_id: str, **updates: Any) -> None:
        with self._lock:
            job = self._jobs[job_id]
            for key, value in updates.items():
                setattr(job, key, value)
            job.updated_at = self._now()

    def _append_event(self, job_id: str, stage: str, message: str, progress: int) -> None:
        with self._lock:
            job = self._jobs[job_id]
            job.events.append(
                {
                    "timestamp": self._now(),
                    "stage": stage,
                    "message": message,
                    "progress": progress,
                }
            )
            job.updated_at = self._now()

    def _run_job(self, job_id: str, task: Callable[[Callable[..., None]], dict[str, Any]]) -> None:
        def progress_callback(stage: str, message: str, progress: int) -> None:
            self._update_job(job_id, status="running", stage=stage, message=message, progress=progress)
            self._append_event(job_id, stage, message, progress)

        self._update_job(job_id, status="running", stage="starting", message="Initializing scan.", progress=2)
        try:
            result = task(progress_callback)
        except Exception as exc:
            self._update_job(
                job_id,
                status="failed",
                stage="failed",
                message="Scan failed.",
                progress=100,
                error=f"{exc}\n{traceback.format_exc()}",
            )
            return

        self._update_job(
            job_id,
            status="completed",
            stage="completed",
            message="Scan completed.",
            progress=100,
            result=result,
        )

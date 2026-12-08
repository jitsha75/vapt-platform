"""Worker process: claims jobs from one queue and runs them, one at a time."""

from __future__ import annotations

import logging
import signal
import time

from vapt import engine
from vapt.db import init_db, session_scope

log = logging.getLogger("vapt.worker")
_stop = False


def _handle(signum, frame):  # noqa: ARG001
    global _stop
    _stop = True


def run_forever(queue: str, poll_seconds: float = 3.0) -> None:
    signal.signal(signal.SIGTERM, _handle)
    signal.signal(signal.SIGINT, _handle)
    init_db()
    with session_scope() as s:
        n = engine.requeue_stale(s)
        if n:
            log.info("requeued %d stale jobs", n)
    log.info("worker started on queue %s", queue)
    while not _stop:
        if not work_once(queue):
            time.sleep(poll_seconds)


def work_once(queue: str) -> bool:
    """Claim and run one job. Returns False when the queue was empty."""
    with session_scope() as s:
        job = engine.claim_job(s, queue)
        if not job:
            return False
        job_id, scan_id, tool = job.id, job.scan_id, job.tool
    log.info("job %s: %s for scan %s", job_id, tool, scan_id)
    with session_scope() as s:
        from vapt.models import Job

        engine.run_job(s, s.get(Job, job_id))
    with session_scope() as s:
        if engine.finalize_scan_if_done(s, scan_id):
            log.info("scan %s finished", scan_id)
            engine.cleanup_scan_workdir(scan_id)
    return True

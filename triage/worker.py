"""Takes scans from the queue, one at a time per worker."""
import os
import signal
import socket
import subprocess
import tempfile
import threading
import time
from pathlib import Path

import psycopg
from prometheus_client import Counter, Gauge, Histogram, start_http_server

from . import cli, jobs, llm
from .log import event
from .policy import Policy

PROMISE = 600   # a scan should be done ten minutes after it was asked for
SCANS = Counter("triage_scans_total", "Finished attempts", ["outcome"])
PROMISED = Counter("triage_promise_total", "Scans that ended, by whether they kept the promise", ["kept"])
AGE = Histogram("triage_request_to_result_seconds", "From request to result", buckets=(5, 15, 30, 60, 120, 300, 600, 1200, 3600))
ALERTS = Counter("triage_alerts_total", "Alerts judged", ["verdict"])
TOKENS = Counter("triage_ai_tokens_total", "AI tokens", ["direction"])
BEAT = Gauge("triage_worker_last_loop_timestamp_seconds", "When this worker last looked for work")
for outcome in ("done", "retry", "dead", "lost"):
    SCANS.labels(outcome)
for kept in ("yes", "no"):
    PROMISED.labels(kept)


class Permanent(Exception):
    """Trying again won't help."""


class NoAI:
    """Used in drills and when no key is set. Every alert is left for a person."""
    model, effort = "none", "none"

    def __init__(self):
        self.used, self.wait = [0, 0, 0], float(os.environ.get("DRILL_SECONDS", 0))

    def ask(self, *args):
        time.sleep(self.wait)
        raise llm.AIError("AI is turned off")


def fetch(repo, commit, folder):
    """Downloads one version of a repo without running anything from it."""
    base = os.environ.get("GIT_BASE", "https://github.com/")
    env = {"PATH": os.environ["PATH"], "HOME": folder, "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1"}
    target = str(Path(folder) / "repo")
    safe = ["git", "-c", "core.hooksPath=/dev/null", "-c", "core.symlinks=false", "-c", "protocol.allow=never", "-c", f"protocol.{base.split(':')[0]}.allow=always"]
    steps = [["init", "-q", target], ["-C", target, "fetch", "-q", "--depth", "1", "--no-tags", base + repo, commit or "HEAD"], ["-C", target, "checkout", "-q", "FETCH_HEAD"]]
    for step in steps:
        done = subprocess.run(safe + step, capture_output=True, text=True, timeout=120, env=env)
        if done.returncode:
            wrong = done.stderr.strip()[-300:]
            missing = any(t in wrong.lower() for t in ("not found", "could not read username", "not our ref", "access denied", "couldn't find remote"))
            raise (Permanent if missing else RuntimeError)(f"git: {wrong}")
    return target


def scan(row, ai):
    with tempfile.TemporaryDirectory() as folder:
        path = Path(fetch(row["repo"], row["commit_sha"], folder))
        try:
            policy = Policy.load(path)
        except ValueError as error:
            raise Permanent(str(error)) from error
        before = list(ai.used)
        results, notes, left, _ = cli.scan(path, limit=int(os.environ.get("ALERT_LIMIT", 15)), ai=ai, policy=policy)
    for r in results:
        ALERTS.labels(r["verdict"]).inc()
    TOKENS.labels("in").inc(ai.used[1] - before[1])
    TOKENS.labels("out").inc(ai.used[2] - before[2])
    return {"results": results, "notes": notes, "not_checked": left, "failed_policy": bool(policy.fails(results))}


class Worker:
    def __init__(self, url, ai, work=scan):
        self.url, self.ai, self.work = url, ai, work
        self.name, self.stop, self.current = f"{socket.gethostname()}-{os.getpid()}", threading.Event(), None

    def keep_lease(self, row, done, lost):
        """Renews from its own connection. A short database outage is fine as long as the lease lasts."""
        db = None
        while not done.wait(jobs.LEASE / 3):
            try:
                db = db or jobs.connect(self.url)
                if not jobs.renew(db, row):
                    return lost.set()
            except psycopg.Error:
                db = None
        if db:
            db.close()

    def save(self, action, *args):
        """The work is done, so ride out a database restart rather than throw it away."""
        for wait in (0, 1, 2, 4, 8, 8):
            time.sleep(wait)
            try:
                with jobs.connect(self.url) as db:
                    return action(db, *args)
            except psycopg.OperationalError as error:
                event("save_retry", error=error)
        raise psycopg.OperationalError("the database is still down")

    def handle(self, row):
        started, done, lost = time.time(), threading.Event(), threading.Event()
        threading.Thread(target=self.keep_lease, args=(row, done, lost), daemon=True).start()
        event("started", scan=row["id"], repo=row["repo"], attempt=row["attempts"])
        try:
            result = self.work(row, self.ai)
            saved = self.save(jobs.finish, row, result)
            outcome = "done" if saved else "lost"
            if saved:
                AGE.observe(saved["age"])
                PROMISED.labels("yes" if saved["age"] <= PROMISE else "no").inc()
        except psycopg.Error:
            raise
        except Exception as error:
            dead = self.save(jobs.fail, row, f"{type(error).__name__}: {error}", isinstance(error, Permanent))
            outcome = "dead" if dead else "retry"
            if dead and not isinstance(error, Permanent):
                PROMISED.labels("no").inc()
            event("failed", scan=row["id"], error=error)
        finally:
            done.set()
        SCANS.labels(outcome).inc()
        event(outcome, scan=row["id"], seconds=round(time.time() - started, 2))

    def run(self):
        db, wait = None, 1
        while not self.stop.is_set():
            try:
                db = db or jobs.connect(self.url)
                self.current = jobs.claim(db, self.name)
                BEAT.set_to_current_time()
                wait = 1
                if self.current:
                    self.handle(self.current)
                    self.current = None
                else:
                    self.stop.wait(1)
            except psycopg.Error as error:
                event("database_down", error=error, retry_in=wait)
                db = None
                self.stop.wait(wait)
                wait = min(wait * 2, 15)

    def quit(self, *_):
        """Kubernetes asks nicely before it kills. Hand the scan back so nobody waits for the lease."""
        self.stop.set()
        if self.current:
            row = self.current
            try:
                with jobs.connect(self.url) as db:
                    jobs.give_back(db, row)
                event("gave_back", scan=row["id"])
            except psycopg.Error:
                pass
            os._exit(0)


def main():
    backend = os.environ.get("AI_BACKEND", "api")
    start_http_server(9000)
    worker = Worker(os.environ["DATABASE_URL"], NoAI() if backend == "none" else llm.connect(backend))
    signal.signal(signal.SIGTERM, worker.quit)
    signal.signal(signal.SIGINT, worker.quit)
    event("ready", worker=worker.name, ai=backend)
    worker.run()


if __name__ == "__main__":
    main()

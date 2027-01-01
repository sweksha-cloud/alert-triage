"""The service's front door: takes scan requests and GitHub push webhooks, and puts them in the queue."""
import hashlib
import hmac
import json
import os
import re
import time
import uuid

import psycopg
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, generate_latest
from psycopg_pool import ConnectionPool, PoolTimeout
from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from . import jobs
from .log import event

REPO = re.compile(r"[A-Za-z0-9][\w.-]{0,38}/[\w.-]{1,100}")
LIMIT = 1_000_000
REQUESTS = Counter("triage_http_requests_total", "Requests", ["route", "code"])
SECONDS = Histogram("triage_http_seconds", "Time to answer", ["route"], buckets=(.01, .025, .05, .1, .25, .5, 1, 2.5, 5))
QUEUE = Gauge("triage_queue", "Scans by state", ["state"])
OLDEST = Gauge("triage_oldest_unfinished_seconds", "Age of the oldest scan that isn't finished")


def make_app(url, token, secret, owners):
    pool = ConnectionPool(url, min_size=1, max_size=5, timeout=3, open=False, check=ConnectionPool.check_connection,
                          kwargs={"autocommit": True, "row_factory": psycopg.rows.dict_row, "connect_timeout": 3})

    def allowed(repo):
        return isinstance(repo, str) and REPO.fullmatch(repo) and ".." not in repo and repo.split("/")[0].lower() in owners

    def enqueue(repo, commit, key):
        with pool.connection() as db:
            scan, new = jobs.add(db, repo, commit, key)
        event("queued" if new else "duplicate", scan=scan, repo=repo)
        return JSONResponse({"id": str(scan), "new": new}, 202 if new else 200)

    async def body(request):
        size, parts = 0, []
        async for part in request.stream():
            size += len(part)
            if size > LIMIT:
                return None
            parts.append(part)
        return b"".join(parts)

    def signed_in(request):
        return hmac.compare_digest(request.headers.get("authorization", "").encode(), f"Bearer {token}".encode())

    async def create(request):
        if not signed_in(request):
            return JSONResponse({"error": "wrong or missing token"}, 401)
        raw = await body(request)
        try:
            data = json.loads(raw or b"")
            repo, commit, key = data["repo"], str(data.get("commit", "")), str(data.get("key") or uuid.uuid4())
        except (ValueError, KeyError, TypeError, AttributeError):
            return JSONResponse({"error": 'send {"repo": "owner/name"}'}, 400)
        if not allowed(repo) or not re.fullmatch(r"[0-9a-f]{0,40}", commit):
            return JSONResponse({"error": "that repo isn't allowed"}, 403)
        return await run_in_threadpool(enqueue, repo, commit, f"api:{key[:200]}")

    async def webhook(request):
        raw = await body(request)
        if raw is None:
            return JSONResponse({"error": "too large"}, 413)
        want = "sha256=" + hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(request.headers.get("x-hub-signature-256", "").encode(), want.encode()):
            return JSONResponse({"error": "bad signature"}, 401)
        if request.headers.get("x-github-event") != "push":
            return JSONResponse({"skipped": "only pushes are scanned"})
        try:
            data = json.loads(raw)
            repo, commit, main = data["repository"]["full_name"], data["after"], f"refs/heads/{data['repository']['default_branch']}"
        except (ValueError, KeyError, TypeError):
            return JSONResponse({"error": "not a push"}, 400)
        if data.get("ref") != main or data.get("deleted") or not re.fullmatch(r"[0-9a-f]{40}", str(commit)):
            return JSONResponse({"skipped": "not the main branch"})
        if not allowed(repo):
            return JSONResponse({"error": "that repo isn't allowed"}, 403)
        return await run_in_threadpool(enqueue, repo, commit, f"push:{repo}:{commit}")

    def show(request):
        if not signed_in(request):
            return JSONResponse({"error": "wrong or missing token"}, 401)
        try:
            wanted = uuid.UUID(request.path_params["id"])
        except ValueError:
            return JSONResponse({"error": "no such scan"}, 404)
        with pool.connection() as db:
            row = db.execute("select id, repo, commit_sha, status, attempts, error, result, created, finished from scans where id = %s", (wanted,)).fetchone()
        return JSONResponse(json.loads(json.dumps(row, default=str))) if row else JSONResponse({"error": "no such scan"}, 404)

    def live(request):
        return JSONResponse({"ok": True})

    def ready(request):
        with pool.connection() as db:
            db.execute("select 1 from scans limit 1")
        return JSONResponse({"ok": True})

    def metrics(request):
        try:
            with pool.connection() as db:
                now = jobs.health(db)
            for state in ("queued", "running", "dead"):
                QUEUE.labels(state).set(now[state])
            OLDEST.set(now["oldest"])
        except (psycopg.Error, PoolTimeout):
            # no number is better than an old one that looks fine
            QUEUE.clear()
            OLDEST.set(float("nan"))
        return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)

    async def database_down(request, error):
        return JSONResponse({"error": "try again soon"}, 503, headers={"Retry-After": "5"})

    class Measure:
        def __init__(self, app):
            self.app = app

        async def __call__(self, scope, receive, send):
            if scope["type"] != "http":
                return await self.app(scope, receive, send)
            started, code = time.perf_counter(), ["500"]

            async def watch(message):
                if message["type"] == "http.response.start":
                    code[0] = str(message["status"])
                await send(message)
            try:
                await self.app(scope, receive, watch)
            finally:
                known = scope["path"] if scope["path"] in ("/webhook", "/scans", "/healthz", "/readyz", "/metrics") else "/scans/id" if scope["path"].startswith("/scans/") else "other"
                REQUESTS.labels(known, code[0]).inc()
                SECONDS.labels(known).observe(time.perf_counter() - started)

    app = Starlette(routes=[Route("/scans", create, methods=["POST"]), Route("/scans/{id}", show), Route("/webhook", webhook, methods=["POST"]),
                            Route("/healthz", live), Route("/readyz", ready), Route("/metrics", metrics)],
                    exception_handlers={psycopg.Error: database_down, PoolTimeout: database_down})
    app.add_middleware(Measure)
    pool.open()
    return app


def main():
    import uvicorn
    env = os.environ
    for name in ("API_TOKEN", "WEBHOOK_SECRET"):
        if len(env.get(name, "")) < 16:
            raise SystemExit(f"{name} has to be at least 16 characters")
    owners = {o.strip().lower() for o in env["ALLOWED_OWNERS"].split(",") if o.strip()}
    uvicorn.run(make_app(env["DATABASE_URL"], env["API_TOKEN"], env["WEBHOOK_SECRET"], owners), host="0.0.0.0", port=8000,  # noqa: S104 (a container has to listen on all addresses)
                access_log=False, log_level="warning", timeout_graceful_shutdown=20)


if __name__ == "__main__":
    main()

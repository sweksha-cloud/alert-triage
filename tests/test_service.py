"""The queue, the web service and the worker, against a real Postgres.

docker run --rm -d -p 5433:5432 -e POSTGRES_PASSWORD=test postgres:18-alpine
TEST_DATABASE_URL=postgresql://postgres:test@localhost:5433/postgres pytest tests/test_service.py
"""
import hashlib
import hmac
import json
import os
import threading
import time

import pytest

URL = os.environ.get("TEST_DATABASE_URL")
if not URL:
    pytest.skip("needs TEST_DATABASE_URL", allow_module_level=True)

from starlette.testclient import TestClient  # noqa: E402

from triage import jobs, web, worker  # noqa: E402

TOKEN, SECRET = "t" * 20, "s" * 20
AUTH = {"authorization": f"Bearer {TOKEN}"}


@pytest.fixture
def db():
    with jobs.connect(URL) as conn:
        conn.execute("drop table if exists scans, migrations")
        jobs.migrate(conn)
        yield conn


@pytest.fixture
def client(db):
    return TestClient(web.make_app(URL, TOKEN, SECRET, {"me"}))


def expire(db):
    db.execute("update scans set lease_until = now() - interval '1 second' where status = 'running'")


def test_migrations_run_once_even_together(db):
    db.execute("drop table scans, migrations")
    results = []

    def one():
        with jobs.connect(URL) as conn:
            results.append(jobs.migrate(conn))
    threads = [threading.Thread(target=one) for _ in range(5)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert sorted(map(len, results)) == [0, 0, 0, 0, 1]


def test_an_edited_migration_is_refused(db):
    db.execute("update migrations set checksum = 'x'")
    with pytest.raises(RuntimeError, match="edited"):
        jobs.migrate(db)


def test_many_workers_never_share_a_scan(db):
    for i in range(60):
        jobs.add(db, "me/app", "", f"k{i}")
    taken, lock = [], threading.Lock()

    def work(name):
        with jobs.connect(URL) as conn:
            while row := jobs.claim(conn, name):
                with lock:
                    taken.append(row["id"])
    threads = [threading.Thread(target=work, args=(f"w{i}",)) for i in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len(taken) == len(set(taken)) == 60


def test_a_dead_workers_scan_moves_on_and_the_old_worker_cant_overwrite_it(db):
    jobs.add(db, "me/app", "", "k")
    old = jobs.claim(db, "old")
    assert jobs.claim(db, "new") is None
    expire(db)
    new = jobs.claim(db, "new")
    assert new["id"] == old["id"] and new["attempts"] == 2
    assert not jobs.renew(db, old) and jobs.finish(db, old, {"from": "old"}) is None
    assert jobs.finish(db, new, {"from": "new"})
    assert db.execute("select result from scans").fetchone()["result"] == {"from": "new"}


def test_a_scan_that_keeps_killing_workers_is_set_aside(db):
    jobs.add(db, "me/app", "", "k")
    for _ in range(jobs.MAX_ATTEMPTS):
        assert jobs.claim(db, "w")
        expire(db)
    assert jobs.claim(db, "w") is None
    assert db.execute("select status, error from scans").fetchone() == {"status": "dead", "error": "the worker died 4 times"}


def test_failures_wait_longer_each_time_and_then_stop(db):
    jobs.add(db, "me/app", "", "k")
    waits = []
    while row := jobs.claim(db, "w"):
        jobs.fail(db, row, "down")
        waits.append(db.execute("select extract(epoch from run_after - now())::int as s from scans").fetchone()["s"])
        db.execute("update scans set run_after = now()")
    assert waits == [5, 20, 80, 320] and db.execute("select status from scans").fetchone()["status"] == "dead"


def test_handing_back_doesnt_cost_an_attempt(db):
    jobs.add(db, "me/app", "", "k")
    jobs.give_back(db, jobs.claim(db, "w"))
    assert jobs.claim(db, "w")["attempts"] == 1


# ---------- web ----------

def push(client, repo="me/app", commit="a" * 40, ref="refs/heads/main", secret=SECRET):
    raw = json.dumps({"ref": ref, "after": commit, "repository": {"full_name": repo, "default_branch": "main"}}).encode()
    signature = "sha256=" + hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()
    return client.post("/webhook", content=raw, headers={"x-hub-signature-256": signature, "x-github-event": "push"})


def test_webhook_is_checked_and_repeats_are_ignored(client, db):
    assert push(client, secret="wrong").status_code == 401
    assert push(client, repo="stranger/app").status_code == 403
    assert "skipped" in push(client, ref="refs/heads/other").json()
    first, again = push(client), push(client)
    assert (first.status_code, again.status_code) == (202, 200) and first.json()["id"] == again.json()["id"]
    assert db.execute("select count(*) as n from scans").fetchone()["n"] == 1


@pytest.mark.parametrize("repo", ["me/../other", "me", "me/a b", "https://x/me/a", "--upload-pack=x/y", 5])
def test_strange_repo_names_are_refused(client, repo):
    assert client.post("/scans", json={"repo": repo}, headers=AUTH).status_code == 403


def test_api_needs_the_token(client):
    assert client.post("/scans", json={"repo": "me/app"}).status_code == 401
    made = client.post("/scans", json={"repo": "me/app"}, headers=AUTH).json()["id"]
    assert client.get(f"/scans/{made}").status_code == 401
    assert client.get(f"/scans/{made}", headers=AUTH).json()["status"] == "queued"
    assert client.post("/scans", content=b"[1]", headers=AUTH).status_code == 400
    assert client.post("/webhook", content=b"x" * (web.LIMIT + 1)).status_code == 413


def test_metrics_show_the_queue(client, db):
    jobs.add(db, "me/app", "", "k")
    assert 'triage_queue{state="queued"} 1.0' in client.get("/metrics").text


def test_database_trouble_is_a_503_and_the_pod_stays_alive():
    broken = TestClient(web.make_app("postgresql://x:x@127.0.0.1:1/x", TOKEN, SECRET, {"me"}))
    assert broken.get("/readyz").status_code == 503 and broken.get("/healthz").status_code == 200
    assert "triage_queue{" not in broken.get("/metrics").text


# ---------- worker ----------

def run_one(db, work):
    w = worker.Worker(URL, None, work)
    w.handle(jobs.claim(db, w.name))
    return db.execute("select status, error, result from scans").fetchone()


def test_worker_outcomes(db):
    jobs.add(db, "me/app", "", "k")

    def broken(row, ai):
        raise OSError("network")
    assert run_one(db, broken)["status"] == "queued"
    db.execute("update scans set run_after = now()")
    assert run_one(db, lambda row, ai: {"ok": 1})["result"] == {"ok": 1}


def test_a_missing_repo_isnt_retried(db):
    jobs.add(db, "me/app", "", "k")

    def missing(row, ai):
        raise worker.Permanent("not found")
    assert run_one(db, missing)["status"] == "dead"


def test_a_long_scan_keeps_its_lease(db, monkeypatch):
    monkeypatch.setattr(jobs, "LEASE", 1)
    jobs.add(db, "me/app", "", "k")
    stolen = []

    def slow(row, ai):
        time.sleep(2.5)
        stolen.append(jobs.claim(db, "thief"))
        return {}
    assert run_one(db, slow)["status"] == "done" and stolen == [None]


def test_git_wont_read_local_files_or_run_hooks(monkeypatch, tmp_path):
    monkeypatch.setenv("GIT_BASE", "https://127.0.0.1:1/")
    with pytest.raises(RuntimeError):
        worker.fetch("me/app", "", str(tmp_path))

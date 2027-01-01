"""A job queue in Postgres.

A worker borrows a scan for a short time and keeps renewing it. If the worker dies, the time runs out
and another one picks the scan up. Each attempt has a number, so a worker that was only slow, not dead,
can't overwrite the result of the one that replaced it.
"""
import hashlib
from importlib import resources

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

LEASE = 30          # seconds
MAX_ATTEMPTS = 4


def connect(url):
    return psycopg.connect(url, autocommit=True, row_factory=dict_row, connect_timeout=5)


def migrate(db):
    """Applies new migration files once each, even when several pods start together."""
    done = []
    with db.transaction():
        db.execute("select pg_advisory_xact_lock(7331)")
        db.execute("create table if not exists migrations (name text primary key, checksum text not null, at timestamptz default now())")
        applied = {r["name"]: r["checksum"] for r in db.execute("select name, checksum from migrations")}
        for file in sorted(resources.files("triage.migrations").iterdir(), key=lambda f: f.name):
            if not file.name.endswith(".sql"):
                continue
            text = file.read_text()
            checksum = hashlib.sha256(text.encode()).hexdigest()
            if file.name in applied:
                if applied[file.name] != checksum:
                    raise RuntimeError(f"{file.name} was edited after it was applied. Add a new file instead.")
                continue
            db.execute(text)
            db.execute("insert into migrations(name, checksum) values (%s, %s)", (file.name, checksum))
            done.append(file.name)
    return done


def add(db, repo, commit, key):
    """Returns (id, is_new)."""
    row = db.execute("insert into scans(repo, commit_sha, request_key) values (%s, %s, %s) on conflict (request_key) do nothing returning id", (repo, commit, key)).fetchone()
    if row:
        return row["id"], True
    return db.execute("select id from scans where request_key = %s", (key,)).fetchone()["id"], False


def claim(db, worker):
    db.execute("""update scans set status = 'dead', finished = now(), error = 'the worker died ' || attempts || ' times'
                  where status = 'running' and lease_until < now() and attempts >= %s""", (MAX_ATTEMPTS,))
    return db.execute("""
        update scans set status = 'running', worker = %s, attempts = attempts + 1, lease_until = now() + make_interval(secs => %s)
        where id = (select id from scans
                    where (status = 'queued' and run_after <= now()) or (status = 'running' and lease_until < now())
                    order by created for update skip locked limit 1)
        returning *""", (worker, LEASE)).fetchone()


MINE = " where id = %s and worker = %s and attempts = %s and status = 'running'"


def renew(db, scan):
    """False means another worker has taken over."""
    return db.execute("update scans set lease_until = now() + make_interval(secs => %s)" + MINE, (LEASE, scan["id"], scan["worker"], scan["attempts"])).rowcount == 1


def finish(db, scan, result):
    return db.execute("update scans set status = 'done', finished = now(), error = '', result = %s" + MINE + " returning extract(epoch from now() - created)::float as age",
                      (Jsonb(result), scan["id"], scan["worker"], scan["attempts"])).fetchone()


def fail(db, scan, error, permanent=False):
    """Try again later, waiting longer each time, or give up."""
    dead = permanent or scan["attempts"] >= MAX_ATTEMPTS
    db.execute("update scans set status = %s, error = %s, run_after = now() + make_interval(secs => %s), finished = case when %s then now() end" + MINE,
               ("dead" if dead else "queued", error[:500], 5 * 4 ** (scan["attempts"] - 1), dead, scan["id"], scan["worker"], scan["attempts"]))
    return dead


def give_back(db, scan):
    """Used when a worker is told to stop. Doesn't count as an attempt."""
    db.execute("update scans set status = 'queued', run_after = now(), attempts = attempts - 1" + MINE, (scan["id"], scan["worker"], scan["attempts"]))


def health(db):
    return db.execute("""select count(*) filter (where status = 'queued') as queued, count(*) filter (where status = 'running') as running,
                                count(*) filter (where status = 'dead' and finished > now() - interval '1 day') as dead,
                                coalesce(extract(epoch from now() - min(created) filter (where status in ('queued', 'running'))), 0)::float as oldest
                         from scans""").fetchone()

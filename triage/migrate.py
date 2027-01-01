"""Prepares the database. On a fresh cluster the database may start later than this does, so it waits."""
import os
import time

import psycopg

from . import jobs
from .log import event


def main(url, patience=90):
    started = time.monotonic()
    while True:
        try:
            with jobs.connect(url) as db:
                return event("migrated", files=", ".join(jobs.migrate(db)) or "nothing new")
        except psycopg.OperationalError as error:
            if time.monotonic() - started > patience:
                raise
            event("waiting_for_database", error=error)
            time.sleep(2)


if __name__ == "__main__":
    main(os.environ["DATABASE_URL"])

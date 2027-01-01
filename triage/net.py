"""Cached downloads. Only public package names and versions ever leave the computer."""
import hashlib
import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path

CACHE = Path(os.environ.get("TRIAGE_CACHE", Path.home() / ".cache/alert-triage"))
LIMIT = 40_000_000


def get(url, body=None, max_age=86400):
    """Returns bytes, or None when the page doesn't exist."""
    if not url.startswith("https://"):
        raise ValueError("only https addresses are allowed")
    data = json.dumps(body).encode() if body is not None else None
    spot = CACHE / "web" / hashlib.sha256(url.encode() + (data or b"")).hexdigest()
    if spot.exists() and time.time() - spot.stat().st_mtime < max_age:
        return spot.read_bytes()
    request = urllib.request.Request(url, data=data, headers={"User-Agent": "alert-triage", "Content-Type": "application/json"})
    for attempt in range(3):
        try:
            with urllib.request.urlopen(request, timeout=40) as reply:
                content = reply.read(LIMIT + 1)
            break
        except urllib.error.HTTPError as error:
            if error.code in (403, 404, 410, 422):
                return None
            if attempt == 2:
                raise
        except (urllib.error.URLError, TimeoutError):
            if attempt == 2:
                raise
        time.sleep(1.5 * (attempt + 1))
    if len(content) > LIMIT:
        return None
    spot.parent.mkdir(parents=True, exist_ok=True)
    part = spot.with_name(f"{spot.name}.{os.getpid()}.{time.monotonic_ns()}")
    part.write_bytes(content)
    part.replace(spot)
    return content


def get_json(url, body=None, max_age=86400):
    content = get(url, body, max_age)
    return json.loads(content) if content else None

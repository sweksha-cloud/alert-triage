"""One JSON object per line, so logs can be searched by scan."""
import json
import sys
import time


def event(what, **details):
    print(json.dumps({"at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "event": what, **{k: str(v) if not isinstance(v, (int, float, bool)) else v for k, v in details.items()}}),
          file=sys.stderr, flush=True)

"""Breaks the running service on purpose and measures what users would notice.

deploy/up.sh                      start the drill setup first
python drills/run.py              all drills, about 12 minutes
python drills/run.py database     one of them
"""
import json
import os
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from base64 import b64decode
from collections import Counter
from pathlib import Path

NAME = os.environ.get("CLUSTER", "triage")
CONTEXT, WEB = f"kind-{NAME}", "http://127.0.0.1:8088"
HERE = Path(__file__).parent


def run(*command, check=True, **more):
    done = subprocess.run(command, capture_output=True, text=True, **more)
    if check and done.returncode:
        raise RuntimeError(f"{' '.join(command)[:120]}: {done.stderr[-400:]}")
    return done


def kube(*args, check=True):
    return run("kubectl", "--context", CONTEXT, "-n", "triage", *args, check=check).stdout


def sql(text):
    return kube("exec", "postgres-0", "--", "psql", "-U", "triage", "-Atc", text).strip()


def prometheus(query):
    raw = kube("get", "--raw", "/api/v1/namespaces/monitoring/services/prometheus:9090/proxy/api/v1/query?query=" + urllib.parse.quote(query))
    return json.loads(raw)["data"]["result"]


TOKEN = None


def request(path, body=None):
    """Returns (code, reply). Code 0 means no answer at all."""
    global TOKEN
    TOKEN = TOKEN or b64decode(kube("get", "secret", "triage", "-o", "jsonpath={.data.API_TOKEN}")).decode()
    data = json.dumps(body).encode() if body else None
    try:
        with urllib.request.urlopen(urllib.request.Request(WEB + path, data=data, headers={"Authorization": f"Bearer {TOKEN}"}), timeout=8) as reply:
            return reply.status, json.load(reply)
    except urllib.error.HTTPError as error:
        return error.code, {}
    except (OSError, ValueError):
        return 0, {}


def ask():
    code, reply = request("/scans", {"repo": "demo/app"})
    if code != 202:
        raise RuntimeError(f"the service answered {code}")
    return reply["id"]


def wait(test, limit, what):
    started = time.time()
    while time.time() - started < limit:
        try:
            if got := test():
                return got
        except (RuntimeError, KeyError):
            pass
        time.sleep(.3)
    raise AssertionError(f"waited {limit}s for {what}")


def status(scan):
    return request(f"/scans/{scan}")[1].get("status")


def idle():
    wait(lambda: sql("select count(*) from scans where status in ('queued', 'running')") == "0", 240, "an empty queue")


class Visitors:
    """Keeps sending requests in the background and remembers how each one went."""

    def __init__(self, every=.2):
        self.codes, self.scans, self.down, self.stop, self.every = Counter(), [], [], threading.Event(), every

    def visit(self):
        while not self.stop.wait(self.every):
            code, reply = request("/scans", {"repo": "demo/app"})
            self.codes[code] += 1
            if code == 202:
                self.scans.append(reply["id"])
            else:
                self.down.append(time.time())

    def __enter__(self):
        self.thread = threading.Thread(target=self.visit)
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.stop.set()
        self.thread.join()

    def finished(self):
        """Every request that was accepted has to end up done, exactly once."""
        idle()
        ids = ",".join(f"'{i}'" for i in self.scans)
        done = int(sql(f"select count(*) from scans where status = 'done' and id in ({ids})"))
        assert done == len(self.scans), f"{len(self.scans) - done} accepted scans were lost"
        return f"{done} of {len(self.scans)}"


def holder(scan):
    return wait(lambda: sql(f"select worker from scans where id = '{scan}' and status = 'running'"), 60, "a worker to start").rpartition("-")[0]


def crash():
    """A worker dies mid-scan with no warning, like running out of memory."""
    idle()
    scan = ask()
    pod = holder(scan)
    node = kube("get", "pod", pod, "-o", "jsonpath={.spec.nodeName}")
    uid = kube("get", "pod", pod, "-o", "jsonpath={.status.containerStatuses[0].containerID}").rpartition("/")[2]
    pid = json.loads(run("docker", "exec", node, "crictl", "inspect", uid).stdout)["info"]["pid"]
    started = time.time()
    run("docker", "exec", node, "kill", "-9", str(pid))
    wait(lambda: status(scan) == "done", 120, "another try")
    took = time.time() - started
    attempts = request(f"/scans/{scan}")[1]["attempts"]
    assert attempts == 2 and took < 60
    return {"what happened": "another attempt finished the scan", "recovered in": f"{took:.0f}s"}


def shutdown():
    """Kubernetes moves a worker mid-scan, as it does in every upgrade."""
    idle()
    scan = ask()
    pod = holder(scan)
    started = time.time()
    kube("delete", "pod", pod, "--wait=false")
    wait(lambda: status(scan) == "done", 90, "the scan")
    took = time.time() - started
    attempts = request(f"/scans/{scan}")[1]["attempts"]
    assert attempts == 1 and took < 30
    return {"what happened": "the worker handed the scan back before stopping", "recovered in": f"{took:.0f}s"}


def database():
    """The only database is gone for 20 seconds, with a scan running and requests still coming."""
    idle()
    running = ask()
    holder(running)
    restarts = "jsonpath={.items[*].status.containerStatuses[0].restartCount}"
    before, born = kube("get", "pods", "-l", "app in (web, worker)", "-o", restarts), sql("select pg_postmaster_start_time()")
    with Visitors(.25) as visitors:
        time.sleep(2)
        kube("scale", "statefulset/postgres", "--replicas=0")
        wait(lambda: request("/readyz")[0] == 503, 40, "the outage")
        alive = request("/healthz")[0]
        time.sleep(20)
        back = time.time()
        kube("scale", "statefulset/postgres", "--replicas=1")
        wait(lambda: request("/readyz")[0] == 200, 90, "the database")
        recovered = time.time() - back
        time.sleep(5)
    after = kube("get", "pods", "-l", "app in (web, worker)", "-o", restarts)
    # the autoscaler may have added a pod meanwhile, so compare totals
    before, after = (sum(map(int, counts.split())) for counts in (before, after))
    assert born != sql("select pg_postmaster_start_time()"), "the database never went away"
    assert visitors.codes[503] and set(visitors.codes) <= {202, 503}, f"visitors saw {dict(visitors.codes)}"
    assert alive == 200 and after <= before, f"{after - before} pods restarted because the database was down"
    wait(lambda: status(running) == "done", 90, "the scan that was running")
    return {"what happened": "requests got a clear try-again answer, and no pod restarted", "answers": dict(visitors.codes), "working again after the database returned": f"{recovered:.0f}s",
            "accepted scans finished": visitors.finished()}


def burst():
    """150 scans at once, for a service sized for one or two."""
    idle()
    wait(lambda: kube("get", "deployment", "worker", "-o", "jsonpath={.spec.replicas}") == "1", 150, "workers to scale down")
    started, most, ids = time.time(), 1, []
    lock = threading.Lock()

    def send(count):
        for _ in range(count):
            scan = ask()
            with lock:
                ids.append(scan)
    threads = [threading.Thread(target=send, args=(15,)) for _ in range(10)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    sent = time.time() - started
    full = None
    while sql("select count(*) from scans where status in ('queued', 'running')") != "0":
        ready = int(kube("get", "deployment", "worker", "-o", "jsonpath={.status.readyReplicas}") or 0)
        most = max(most, ready)
        if ready == 6 and not full:
            full = time.time() - started
        assert time.time() - started < 300, "the queue never emptied"
        time.sleep(1)
    took = time.time() - started
    listed = ",".join(f"'{i}'" for i in ids)
    done, attempts = sql(f"select count(*) filter (where status = 'done'), max(attempts) from scans where id in ({listed})").split("|")
    assert len(set(ids)) == 150 == int(done) and most == 6
    return {"what happened": f"workers went from 1 to {most} in {full:.0f}s", "all accepted in": f"{sent:.1f}s", "all done in": f"{took:.0f}s", "finished": f"{done} of 150", "most attempts": int(attempts)}


def good_release():
    """A normal upgrade with visitors on the site."""
    idle()
    with Visitors() as visitors:
        time.sleep(1)
        kube("rollout", "restart", "deployment/web", "deployment/worker")
        kube("rollout", "status", "deployment/web", "--timeout=120s")
        time.sleep(3)
    assert set(visitors.codes) == {202}, f"visitors saw {dict(visitors.codes)}"
    return {"what happened": "nobody noticed", "answers": dict(visitors.codes), "accepted scans finished": visitors.finished()}


def bad_release():
    """A version that crashes at startup is shipped with visitors on the site."""
    idle()
    base = kube("get", "deployment", "web", "-o", "jsonpath={.spec.template.spec.containers[0].image}")
    broken = "alert-triage:broken"
    run("docker", "build", "-q", "-t", broken, "-", input=f"FROM {base}\nENTRYPOINT [\"sh\", \"-c\", \"exit 1\"]\nCMD []\n")
    started = time.time()
    with Visitors() as visitors:
        done = run(str(HERE.parent / "deploy/up.sh"), check=False, env={**os.environ, "SKIP_CLUSTER": "1", "IMAGE": broken, "WAIT": "45s", "CLUSTER": NAME})
        took = time.time() - started
        time.sleep(2)
    now = kube("get", "deployment", "web", "-o", "jsonpath={.spec.template.spec.containers[0].image}")
    assert done.returncode == 1 and now == base, f"exit {done.returncode}, running {now}"
    assert set(visitors.codes) == {202}, f"visitors saw {dict(visitors.codes)}"
    return {"what happened": "the old version kept serving and was put back automatically", "noticed and undone in": f"{took:.0f}s",
            "answers": dict(visitors.codes), "accepted scans finished": visitors.finished()}


def break_in():
    """Pretends a worker was taken over, and checks what it can reach."""
    pod = kube("get", "pods", "-l", "app=worker", "--field-selector=status.phase=Running", "-o", "jsonpath={.items[0].metadata.name}")
    probe = """
import socket, os
def reach(host, port):
    try: socket.create_connection((host, port), 3).close(); return 'open'
    except OSError: return 'blocked'
def write(path):
    try: open(path, 'w').close(); return 'open'
    except OSError: return 'blocked'
print(reach('postgres', 5432), reach('api.osv.dev', 443), reach('web', 80), reach('kubernetes.default.svc.cluster.local', 443), reach('prometheus.monitoring', 9090), reach('169.254.169.254', 80),
      write('/usr/local/lib/x'), 'root' if os.getuid() == 0 else 'not-root', 'token' if os.path.exists('/var/run/secrets/kubernetes.io') else 'no-token')"""
    got = kube("exec", pod, "--", "python", "-c", probe).split()
    assert got == ["open", "open", "blocked", "blocked", "blocked", "blocked", "blocked", "not-root", "no-token"], got
    refused = run("kubectl", "--context", CONTEXT, "-n", "triage", "run", "evil", "--image=alpine", "--privileged", "--restart=Never", check=False)
    assert "violates PodSecurity" in refused.stderr
    return {"what happened": "it reached the database and public websites, and nothing else", "blocked": "other services, the Kubernetes API, metrics, cloud credentials, its own files, a privileged pod"}


def backup():
    """Runs tonight's backup now. It only succeeds if the backup restores."""
    kube("delete", "job", "backup-drill", "--ignore-not-found")
    started = time.time()
    kube("create", "job", "backup-drill", "--from=cronjob/backup")
    wait(lambda: kube("get", "job", "backup-drill", "-o", "jsonpath={.status.succeeded}") == "1", 90, "the backup")
    took, said = time.time() - started, kube("logs", "job/backup-drill").strip().splitlines()[-1]
    assert f"restored {sql('select count(*) from scans')} scans" in said, said
    return {"what happened": said.split(" from ")[0] + " into an empty database, matching the live count", "took": f"{took:.0f}s"}


DRILLS = {"crash": crash, "shutdown": shutdown, "database": database, "good-release": good_release, "bad-release": bad_release, "break-in": break_in, "backup": backup, "burst": burst}


def main():
    chosen, results, failed = sys.argv[1:] or list(DRILLS), {}, 0
    for name in chosen:
        started = time.time()
        try:
            results[name] = {"passed": True, **DRILLS[name]()}
        except (AssertionError, RuntimeError) as error:
            results[name], failed = {"passed": False, "problem": str(error)}, failed + 1
        print(f"{'ok    ' if results[name]['passed'] else 'FAILED'} {name} ({time.time() - started:.0f}s): " + ", ".join(f"{k}: {v}" for k, v in results[name].items() if k != "passed"), flush=True)
    if len(chosen) == len(DRILLS):
        (HERE / "latest.json").write_text(json.dumps({"date": time.strftime("%Y-%m-%d"), "drills": results}, indent=1) + "\n")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()

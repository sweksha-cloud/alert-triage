import json
import subprocess
from datetime import date
from types import SimpleNamespace as Obj

import pytest

from triage import agents, alerts, cli, code, deps, knowledge, llm, net, report, tripwire
from triage.policy import Policy

NOTES = {"vulnerable_parts": ["risky"], "conditions": ["risky gets outside input"], "safe_when": [], "search_for": ["risky"]}


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("tests must not use the network")
    monkeypatch.setattr(net, "get", refuse)


# ---------- lockfiles ----------

def test_package_lock_finds_nested_versions_and_parents():
    lock = {"packages": {"": {"dependencies": {"a": "1", "b": "1"}, "devDependencies": {"t": "1"}},
                         "node_modules/a": {"version": "1.0.0", "dependencies": {"b": "2"}},
                         "node_modules/a/node_modules/b": {"version": "2.0.0"},
                         "node_modules/b": {"version": "1.0.0"},
                         "node_modules/t": {"version": "1.0.0", "dev": True}}}
    found = {(p.name, p.version): p for p in deps.package_lock(json.dumps(lock), "x")}
    assert found[("b", "2.0.0")].parents == {"a"} and not found[("b", "2.0.0")].direct
    assert found[("b", "1.0.0")].direct and not found[("b", "1.0.0")].parents
    assert found[("t", "1.0.0")].dev and not found[("a", "1.0.0")].dev


def test_pnpm_lock_marks_shared_packages_as_not_dev():
    lock = """
lockfileVersion: '9.0'
importers:
  .:
    dependencies: {'@s/web': {specifier: ^1, version: 1.0.0(react@18.0.0)}}
    devDependencies: {tester: {specifier: ^1, version: 1.0.0}}
snapshots:
  '@s/web@1.0.0(react@18.0.0)': {dependencies: {shared: 1.0.0}}
  tester@1.0.0: {dependencies: {shared: 1.0.0, only-test: 1.0.0}}
  shared@1.0.0: {}
  only-test@1.0.0: {}
"""
    found = {p.name: p for p in deps.pnpm_lock(lock, "x")}
    assert found["@s/web"].direct and not found["shared"].dev and found["only-test"].dev
    assert found["shared"].parents == {"@s/web", "tester"}


def test_python_lock():
    lock = """
[[package]]
name = "app"
version = "0"
source = {virtual = "."}
dependencies = [{name = "Flask"}]
[[package]]
name = "flask"
version = "3.0.2"
dependencies = [{name = "werkzeug"}]
[[package]]
name = "werkzeug"
version = "3.0.2"
"""
    found = {p.name: p for p in deps.python_lock(lock, "x")}
    assert set(found) == {"flask", "werkzeug"} and found["flask"].direct and found["werkzeug"].parents == {"flask"}


def test_uv_lock_keeps_every_version_and_marks_dev():
    lock = """
[[package]]
name = "app"
version = "0"
source = {editable = "."}
dependencies = [{name = "numpy", version = "1.0"}, {name = "web"}]
[package.optional-dependencies]
fast = [{name = "speed"}]
[package.dev-dependencies]
dev = [{name = "pytest"}, {name = "web"}]
deploy = [{name = "server"}]
[[package]]
name = "numpy"
version = "1.0"
[[package]]
name = "numpy"
version = "2.0"
[[package]]
name = "web"
version = "1"
dependencies = [{name = "numpy", version = "2.0"}]
[[package]]
name = "speed"
version = "1"
[[package]]
name = "pytest"
version = "8"
dependencies = [{name = "pluggy"}]
[[package]]
name = "pluggy"
version = "1"
[[package]]
name = "server"
version = "1"
"""
    found = {(p.name, p.version): p for p in deps.python_lock(lock, "x")}
    assert found["numpy", "1.0"].direct and not found["numpy", "1.0"].parents
    assert found["numpy", "2.0"].parents == {"web"} and not found["numpy", "2.0"].direct
    assert {name for (name, _), p in found.items() if p.dev} == {"pytest", "pluggy"}
    assert found["speed", "1"].direct and found["server", "1"].direct


def test_poetry_lock_keeps_every_version_and_marks_dev():
    lock = """
[[package]]
name = "a"
version = "1"
groups = ["main"]
[package.dependencies]
b = "*"
[[package]]
name = "b"
version = "1"
groups = ["main", "dev"]
[[package]]
name = "b"
version = "2"
groups = ["main"]
[[package]]
name = "t"
version = "1"
groups = ["dev"]
"""
    found = {(p.name, p.version): p for p in deps.python_lock(lock, "x")}
    assert found["b", "1"].parents == found["b", "2"].parents == {"a"}
    assert [p.name for p in found.values() if p.dev] == ["t"]


def test_unpinned_requirements_are_reported(monkeypatch):
    monkeypatch.setattr(net, "get_json", lambda url, **k: {"info": {"requires_dist": ["b>=1", "c; extra == 'x'"]}} if "/a/" in url else None)
    found, loose = deps.requirements("a==1.0 # main\nB==2.0 \\\n  --hash=sha256:abc\nc==1.0\nd>=3\n-r other.txt\n", "requirements.txt")
    found = {p.name: p for p in found}
    assert loose == ["d"] and found["b"].parents == {"a"} and not found["c"].parents


def test_next_fixed_version_is_picked():
    advisory = {"affected": [{"package": {"name": "x"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.9.2"}]},
                                                                    {"type": "SEMVER", "events": [{"introduced": "2"}, {"fixed": "2.10.0"}]}]}]}
    assert alerts.fixed_version(advisory, deps.Package("npm", "x", "2.9.0", "l")) == "2.10.0"


# ---------- reading code ----------

def test_secrets_and_outside_links_are_never_read(tmp_path):
    (tmp_path / "outside.txt").write_text("private")
    root = tmp_path / "project"
    root.mkdir()
    for name in (".env", ".env.local", "server.pem", "credentials.json"):
        (root / name).write_text("secret")
    (root / "app.py").write_text("import yaml\n")
    (root / "link.txt").symlink_to(tmp_path / "outside.txt")
    (root / "notes.txt").symlink_to(root / ".env")
    assert set(code.Project(root).files) == {"app.py"}
    assert agents.Tools(code.Project(root)).run("read_project", {"path": "../outside.txt", "start": 1}).startswith("No such file")


def test_imports_are_found_in_different_styles(tmp_path):
    (tmp_path / "a.js").write_text("const x = require('lodash/template')\nimport { y } from \"lodash\"\nconst z = await import('lodash')\nrequire('lodash-es')\n")
    hits, _ = code.Project(tmp_path).imports(deps.Package("npm", "lodash", "4", "l"))
    assert [h[1] for h in hits] == [1, 2, 3]


def test_file_names_with_accents_are_read(tmp_path):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / "caf\u00e9.py").write_text("x = 1\n")
    assert list(code.Project(tmp_path).files.values()) == ["x = 1\n"]


def test_each_installed_version_has_its_own_source(tmp_path, monkeypatch):
    monkeypatch.setattr(code, "download", lambda p: {"index.js": f"v{p.version}"})
    old, new = (deps.Package("npm", "ws", v, "l") for v in ("7.0.0", "8.0.0"))
    project = code.Project(tmp_path, [old, new])
    assert project.source("ws") == {"7.0.0/index.js": "v7.0.0", "8.0.0/index.js": "v8.0.0"}
    other = {"kind": "package_line", "package": "ws", "path": "7.0.0/index.js", "line": 1, "text": "v7.0.0", "shows": "s"}
    assert agents.check_evidence({"evidence": [other]}, project, new)
    assert not agents.check_evidence({"evidence": [{**other, "path": "8.0.0/index.js", "text": "v8.0.0"}]}, project, new)


# ---------- knowledge ----------

def test_long_patches_are_searched(monkeypatch):
    noise = "".join(f"diff --git a/docs/page{i}.py b/docs/page{i}.py\n@@ -1 +1 @@\n-colour {i}\n+color {i}\n" for i in range(60))
    patch = noise + "diff --git a/lib/loader.py b/lib/loader.py\n@@ -5 +5 @@\n-def full_load(stream):\n+def full_load(stream, safe=True):\n"
    monkeypatch.setattr(net, "get", lambda url, **k: patch.encode())
    advisory = {"summary": "Unsafe fullLoad", "details": "Loading a stream is unsafe.", "references": [{"url": "https://github.com/a/b/commit/abcdef1"}]}
    found = knowledge.relevant(advisory, k=3)
    assert found[0]["source"] == "advisory" and any("loader.py" in p["source"] for p in found) and len(found) == 4


# ---------- the checks around the agents ----------

class Script:
    """Stands in for the AI with a prepared investigation and skeptic."""

    def __init__(self, claim, second=None, visits=()):
        self.claim, self.second, self.visits = claim, second, visits

    def ask(self, system, user, schema):
        return NOTES

    def work(self, system, user, tools, run, steps):
        if "colleague" in system:
            return self.second
        for name in self.visits:
            run("search_package", {"package": name, "pattern": "x", "path_contains": ""})
        return self.claim


def setup(tmp_path, monkeypatch, parents=()):
    (tmp_path / "app.py").write_text("import thing\n\nthing.safe(1)\n")
    package = deps.Package("PyPI", "thing", "1.0", "l", direct=not parents, parents=set(parents))
    monkeypatch.setattr(code, "download", lambda p: {"thing/__init__.py": "def risky(): pass\ndef safe(x): pass\n"})
    monkeypatch.setattr(knowledge, "relevant", lambda advisory: [])
    project = code.Project(tmp_path, [package, *(deps.Package("PyPI", n, "1", "l") for n in parents)])
    return alerts.Alert("GHSA-x", package, {"summary": "s"}, "HIGH", "1.1"), project


def claim(verdict="not_affected", evidence=None, reason="vulnerable_code_not_in_execute_path"):
    absent = {"kind": "project_has_no_match", "package": "", "path": "", "line": 0, "text": r"\brisky\b", "shows": "never called"}
    return {"verdict": verdict, "reason": reason, "why": "w", "evidence": [absent] if evidence is None else evidence}


def line(text, number=3, path="app.py"):
    return {"kind": "project_line", "package": "", "path": path, "line": number, "text": text, "shows": "s"}


AGREE, OBJECT = {"holds": True, "gap": ""}, {"holds": False, "gap": "used in config"}


def test_not_affected_needs_proof_and_a_skeptic_who_agrees(tmp_path, monkeypatch):
    alert, project = setup(tmp_path, monkeypatch)
    assert agents.triage(Script(claim(), AGREE), alert, project).verdict == "not_affected"
    for script in (Script(claim(), OBJECT), Script(claim(), None), Script(claim(evidence=[]), AGREE), Script(claim(reason=""), AGREE), Script(None),
                   Script(claim(evidence=[line("thing.risky(1)")]), AGREE)):
        assert agents.triage(script, alert, project).verdict == "needs_review"


def test_a_readme_is_not_proof(tmp_path, monkeypatch):
    (tmp_path / "README.md").write_text("We never call risky functions.\n")
    alert, project = setup(tmp_path, monkeypatch)
    said = claim(evidence=[line("We never call risky functions.", 1, "README.md")])
    assert agents.triage(Script(said, AGREE), alert, project).verdict == "needs_review"


def test_absence_is_searched_again(tmp_path, monkeypatch):
    alert, project = setup(tmp_path, monkeypatch)
    wrong = {"kind": "project_has_no_match", "package": "", "path": "", "line": 0, "text": r"thing\.", "shows": "unused"}
    assert agents.triage(Script(claim(evidence=[wrong]), AGREE), alert, project).verdict == "needs_review"


def test_a_broken_search_is_not_proof(tmp_path, monkeypatch):
    alert, project = setup(tmp_path, monkeypatch)
    broken = {"kind": "project_has_no_match", "package": "", "path": "", "line": 0, "text": r"thing\.(safe|risky", "shows": "unused"}
    assert agents.triage(Script(claim(evidence=[broken]), AGREE), alert, project).verdict == "needs_review"
    assert "valid regex" in agents.Tools(project).run("search_project", {"pattern": "(", "path_contains": ""})


def test_saved_results_are_dropped_when_a_parent_changes(tmp_path, monkeypatch):
    monkeypatch.setattr(net, "CACHE", tmp_path / "cache")
    asked = []
    monkeypatch.setattr(agents, "triage", lambda *a: asked.append(1) or agents.Result("not_affected", "w"))
    (tmp_path / "project").mkdir()
    child = deps.Package("npm", "ws", "1", "l", parents={"web"})
    alert = alerts.Alert("GHSA-x", child, {}, "HIGH")
    for version in ("1", "1", "2"):
        cli.remembered(Obj(model="m", effort="e"), alert, code.Project(tmp_path / "project", [child, deps.Package("npm", "web", version, "l")]), False)
    assert len(asked) == 2


def test_packages_that_bring_it_in_must_be_opened(tmp_path, monkeypatch):
    alert, project = setup(tmp_path, monkeypatch, parents=["web", "jobs"])
    missed = agents.triage(Script(claim(), AGREE, visits=["web"]), alert, project)
    assert missed.verdict == "needs_review" and "jobs" in missed.problems[0]
    assert agents.triage(Script(claim(), AGREE, visits=["web", "jobs"]), alert, project).verdict == "not_affected"


def test_affected_needs_a_real_line(tmp_path, monkeypatch):
    alert, project = setup(tmp_path, monkeypatch)
    assert agents.triage(Script(claim("affected", [line("thing.safe(1)")])), alert, project).verdict == "affected"
    assert agents.triage(Script(claim("affected", [line("thing.risky(1)")])), alert, project).verdict == "needs_review"


def test_ai_failure_never_clears_an_alert(tmp_path, monkeypatch):
    alert, project = setup(tmp_path, monkeypatch)
    ai = Script(claim())
    ai.ask = lambda *a: (_ for _ in ()).throw(llm.AIError("down"))
    assert agents.triage(ai, alert, project).verdict == "needs_review"


# ---------- talking to Claude ----------

def block(**k):
    return Obj(**k)


def test_api_loop_runs_tools_and_returns_the_finish_call():
    usage = Obj(input_tokens=1, output_tokens=1)
    replies = [Obj(stop_reason="tool_use", usage=usage, content=[block(type="tool_use", id="1", name="search_project", input={"pattern": "a"}),
                                                                block(type="tool_use", id="2", name="search_project", input={"pattern": "b"})]),
               Obj(stop_reason="tool_use", usage=usage, content=[block(type="tool_use", id="3", name="finish", input={"holds": True})])]
    sent = []
    api = llm.API.__new__(llm.API)
    api.model, api.effort, api.used = "m", "medium", [0, 0, 0]
    api.client = Obj(beta=Obj(messages=Obj(create=lambda **k: (sent.append([*k["messages"]]), replies.pop(0))[1])))
    tools = {"search_project": agents.LOOK["search_project"], "finish": agents.tool("f", holds={"type": "boolean"})}
    assert api.work("s", "u", tools, lambda name, given: given["pattern"], 5) == {"holds": True}
    assert [r["content"] for r in sent[1][2]["content"]] == ["a", "b"] and api.used[0] == 2


def test_command_loop_recovers_from_bad_input():
    replies = [{"calls": [{"tool": "search_project", "input": "not json"}]}, {"calls": [{"tool": "finish", "input": '{"holds": false}'}]}]
    logs, ai = [], llm.ClaudeCommand("m", "medium")
    ai.ask = lambda system, user, schema: (logs.append(user), replies.pop(0))[1]
    tools = {"search_project": agents.LOOK["search_project"], "finish": agents.tool("f", holds={"type": "boolean"})}
    assert ai.work("s", "u", tools, lambda *a: "", 5) == {"holds": False} and "wasn't valid" in logs[1]


# ---------- reports ----------

def test_reports(tmp_path, monkeypatch):
    alert, project = setup(tmp_path, monkeypatch)
    alert.advisory["summary"] = "<img src=x> @someone"
    result = agents.triage(Script(claim(), AGREE), alert, project)
    rows = report.rows([(alert, result)])
    text = report.markdown(rows)
    assert "1 not a risk here" in text and "<img" not in text and "@someone" not in text
    statement = report.openvex(rows)["statements"][0]
    assert statement["status"] == "not_affected" and statement["justification"] in agents.REASONS
    assert statement["products"] == [{"@id": "pkg:pypi/thing@1.0"}]


def test_sarif_points_at_the_code_and_leaves_out_harmless_alerts(tmp_path, monkeypatch):
    alert, project = setup(tmp_path, monkeypatch)
    real = report.rows([(alert, agents.triage(Script(claim("affected", [line("thing.safe(1)")])), alert, project))])
    fine = report.rows([(alert, agents.triage(Script(claim(), AGREE), alert, project))])
    run = report.sarif(real + fine)["runs"][0]
    assert len(run["results"]) == 1 and run["results"][0]["level"] == "error"
    assert run["results"][0]["locations"][0]["physicalLocation"] == {"artifactLocation": {"uri": "app.py"}, "region": {"startLine": 3}}


# ---------- policy ----------

RISK = {"id": "GHSA-x", "reason": "internal tool", "until": date(2027, 1, 31)}


def test_accepted_risks_expire():
    alert = alerts.Alert("GHSA-x", deps.Package("npm", "p", "1", "l"), {}, "HIGH")
    assert Policy({"accept": [RISK]}, date(2027, 1, 31)).acceptance(alert)
    late = Policy({"accept": [RISK]}, date(2027, 2, 1))
    assert late.acceptance(alert) is None and late.expired() == ["GHSA-X"]


@pytest.mark.parametrize("data", [{"accept": [{**RISK, "reason": " "}]}, {"accept": [{"id": "GHSA-x", "reason": "r"}]}, {"fail_on": "maybe"}, {"min_severty": "HIGH"}])
def test_a_sloppy_policy_is_refused(data):
    with pytest.raises(ValueError):
        Policy(data)


def test_severity_limit_never_hides_a_hole_in_use():
    policy = Policy({"min_severity": "HIGH"})
    row = {"verdict": "affected", "severity": "LOW", "exploited": False}
    assert not policy.fails([row]) and policy.fails([{**row, "exploited": True}]) and policy.fails([{**row, "severity": "HIGH"}])


def test_accepted_alerts_are_reported_but_not_investigated(tmp_path, monkeypatch):
    alert, _ = setup(tmp_path, monkeypatch)
    monkeypatch.setattr(deps, "scan", lambda root: ([alert.package], []))
    monkeypatch.setattr(alerts, "find", lambda packages, only=None: [alert])
    results, notes, left, _ = cli.scan(tmp_path, ai=object(), policy=Policy({"accept": [{**RISK, "until": date(2999, 1, 1)}]}))
    assert results == [] and left == 0 and "internal tool" in notes[0]


# ---------- tripwires ----------

PLAN = {"watch": [{"pattern": r"\brisky\(", "means": "risky is used now", "examples": ["lib.risky(x)"]}], "keep": [{"path": "app.py", "text": "SAFE = True", "means": "the switch is off"}]}


@pytest.fixture
def quiet_net(monkeypatch):
    monkeypatch.setattr(net, "get", lambda url, *a, **k: b'{"info": {"requires_dist": ["lib"]}}' if "/helper/" in url else None)
    monkeypatch.setattr(tripwire.knowledge, "relevant", lambda advisory: [])


def cleared(tmp_path, plan, app="SAFE = True\nrisky('fixed')\n"):
    (tmp_path / "requirements.txt").write_text("lib==1.0\n")
    (tmp_path / "app.py").write_text(app)
    package = deps.Package("PyPI", "lib", "1.0", "requirements.txt", direct=True)
    alert = alerts.Alert("GHSA-1", package, {"summary": "s"}, "HIGH")
    replies = plan if isinstance(plan, list) else [plan]
    ai = Obj(ask=lambda *a: replies.pop(0))
    return tripwire.make(ai, alert, agents.Result("not_affected", "only fixed values"), code.Project(tmp_path, [package]), [package]), alert


@pytest.mark.parametrize("name,text,goes_off", [
    ("app.py", "SAFE = True\n\n# moved down\nrisky('fixed')\n", False),
    ("app.py", "SAFE = True\nrisky(request.args['x'])\n", True),
    ("app.py", "risky('fixed')\n", True),
    ("new.py", "from lib import risky\nrisky(1)\n", True),
    ("new.py", "print('hello')\n", False),
    ("notes.md", "never call risky(x)\n", False),
    ("requirements.txt", "lib==1.1\n", True),
    ("requirements.txt", "other==1.1\n", False),
    ("requirements.txt", "lib==1.0\nother==2\n", False),
    ("requirements.txt", "lib==1.0\nhelper==2\n", True),
    ("api/requirements.txt", "lib==1.0\n", True),
])
def test_a_tripwire_notices_what_matters(tmp_path, quiet_net, name, text, goes_off):
    (wire, _), _ = cleared(tmp_path, PLAN)
    tripwire.save(tmp_path, [], [wire], lambda w: False)
    assert not tripwire.watch(tmp_path, deps.scan(tmp_path)[0], code.Project(tmp_path).files)[0]
    (tmp_path / name).parent.mkdir(exist_ok=True)
    (tmp_path / name).write_text(text)
    went_off, total = tripwire.watch(tmp_path, deps.scan(tmp_path)[0], code.Project(tmp_path).files)
    assert bool(went_off) == goes_off and total == 1


def test_a_search_that_misses_its_own_example_is_sent_back_once(tmp_path, quiet_net):
    broken = {"watch": [{"pattern": "riskyy", "means": "m", "examples": ["lib.risky(x)"]}], "keep": []}
    (wire, _), _ = cleared(tmp_path, [broken, PLAN])
    assert wire
    (wire, why), _ = cleared(tmp_path, [broken, broken])
    assert wire is None and "misses its own example" in why


@pytest.mark.parametrize("plan", [
    {"watch": [], "keep": []},
    {"watch": [{"pattern": ".*", "means": "m", "examples": ["x"]}], "keep": []},
    {"watch": [{"pattern": "(", "means": "m", "examples": ["("]}], "keep": []},
    {"watch": PLAN["watch"], "keep": [{"path": "app.py", "text": "not there", "means": "m"}]},
])
def test_useless_tripwires_are_refused(tmp_path, quiet_net, plan):
    assert cleared(tmp_path, [plan, plan])[0][0] is None


def test_an_upgraded_parent_goes_off(tmp_path):
    def packages(version):
        return [deps.Package("PyPI", "lib", "1.0", "uv.lock", parents={"helper"}), deps.Package("PyPI", "helper", version, "uv.lock")]
    wire = {**{k: "" for k in ("id", "version", "lockfile")}, "package": "lib", "watch": [], "keep": []}
    wire["copies"], wire["parents"] = (sorted(map(list, s)) for s in tripwire.installed(packages("1"), "lib"))
    assert not tripwire.tripped(wire, packages("1"), {})
    assert tripwire.tripped(wire, packages("2"), {})


def test_two_versions_side_by_side_stay_quiet():
    both = [deps.Package("npm", "lib", v, "package-lock.json") for v in ("1.0", "2.0")]
    copies, parents = tripwire.installed(both, "lib")
    assert not tripwire.tripped({"package": "lib", "copies": sorted(map(list, copies)), "parents": [], "watch": [], "keep": []}, both, {})


@pytest.mark.parametrize("found,verdict,only,left", [
    (["GHSA-1", "GHSA-2"], "not_affected", None, ["GHSA-1", "GHSA-2"]),
    (["GHSA-1", "GHSA-2"], "affected", ["GHSA-1"], ["GHSA-2"]),
    ([], "", ["GHSA-1"], ["GHSA-2"]),           # upgraded to a fixed version
    ([], "", None, []),
])
def test_arming_again_updates_only_what_changed(tmp_path, quiet_net, monkeypatch, found, verdict, only, left):
    (wire, _), alert = cleared(tmp_path, PLAN)
    tripwire.save(tmp_path, [], [wire, {**wire, "id": "GHSA-2"}], lambda w: False)
    every = [alerts.Alert(i, alert.package, {}, "HIGH") for i in found]
    monkeypatch.setattr(alerts, "find", lambda packages, only=None: [a for a in every if not only or a.id in only])
    monkeypatch.setattr(cli, "remembered", lambda *a: agents.Result(verdict, "why"))
    cli.scan(tmp_path, only, ai=Obj(ask=lambda *a: PLAN), arm=True)
    assert [w["id"] for w in tripwire.load(tmp_path)] == left


def test_a_broken_tripwire_file_is_an_error_not_a_pass(tmp_path):
    (tmp_path / tripwire.NAME).write_text('{"tripwires": [{"id": "x"}]}')
    with pytest.raises(ValueError, match="can't be read"):
        tripwire.load(tmp_path)

"""Runs the made-up projects in cases.toml and compares with two simple rules that use no AI.

python evals/run.py              all cases, about three minutes
python evals/run.py werkzeug ws  only cases whose name or package contains a word
"""
import json
import sys
import tempfile
import time
import tomllib
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from triage import agents, alerts, code, deps, llm

HERE = Path(__file__).parent


def build(case, folder):
    npm, pins = {"": {"dependencies": {}}}, []
    for line in case["packages"]:
        kind, name, version = line.split()
        if kind == "npm":
            npm[""]["dependencies"][name] = version
            npm[f"node_modules/{name}"] = {"version": version}
        else:
            pins.append(f"{name}=={version}")
    if pins:
        (folder / "requirements.txt").write_text("\n".join(pins) + "\n")
    else:
        (folder / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": npm}))
    for path, text in case["files"].items():
        (folder / path).parent.mkdir(parents=True, exist_ok=True)
        (folder / path).write_text(text.lstrip())


def run(case, ai):
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp)
        build(case, folder)
        packages, _ = deps.scan(folder)
        alert = alerts.find(packages, [case["alert"]])[0]
        project = code.Project(folder, packages)
        result = agents.triage(ai, alert, project)
        imported = bool(project.imports(alert.package)[0])
    return {"name": case["name"], "truth": case["truth"], "verdict": result.verdict, "why": result.why, "problems": result.problems,
            "steps": len(result.steps), "rule_all": "affected", "rule_import": "affected" if imported else "not_affected"}


def score(rows, key):
    real, fine = [r for r in rows if r["truth"] == "affected"], [r for r in rows if r["truth"] == "not_affected"]
    return {"real problems wrongly dismissed": f"{sum(r[key] == 'not_affected' for r in real)}/{len(real)}",
            "real problems named": f"{sum(r[key] == 'affected' for r in real)}/{len(real)}",
            "harmless alerts cleared": f"{sum(r[key] == 'not_affected' for r in fine)}/{len(fine)}",
            "false alarms": f"{sum(r[key] == 'affected' for r in fine)}/{len(fine)}"}


def main():
    words = [w.lower() for w in sys.argv[1:]]
    cases = [c for c in tomllib.loads((HERE / "cases.toml").read_text())["case"] if not words or any(w in (c["name"] + " ".join(c["packages"])).lower() for w in words)]
    ai, started = llm.connect(), time.time()
    with ThreadPoolExecutor(6) as pool:
        rows = list(pool.map(lambda c: run(c, ai), cases))
    for r in rows:
        mark = "ok   " if r["verdict"] == r["truth"] else "WRONG" if r["verdict"] != "needs_review" else "left "
        print(f"{mark} {r['name']}: {r['verdict']}" + ("" if mark == "ok   " else f"\n        {r['why']} {r['problems']}"))
    table = {"flag everything": score(rows, "rule_all"), "flag what's imported": score(rows, "rule_import"), "this tool": score(rows, "verdict")}
    for name, scores in table.items():
        print(f"{name:<22}" + ", ".join(f"{k} {v}" for k, v in scores.items()))
    print(f"{time.time() - started:.0f}s, {ai.used[0]} AI calls, {ai.used[1]:,} tokens in, {ai.used[2]:,} out", dict(Counter(r["verdict"] for r in rows)))
    if not words:
        (HERE / "latest.json").write_text(json.dumps({"date": time.strftime("%Y-%m-%d"), "model": ai.model, "effort": ai.effort, "scores": table, "cases": rows}, indent=1) + "\n")


if __name__ == "__main__":
    main()

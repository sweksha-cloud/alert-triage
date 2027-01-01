"""Clears the nine safe projects, sets their tripwires, then makes each edit in changes.toml and sees which ones go off.

python evals/changes.py            all nine, about two minutes
python evals/changes.py jinja ws   only projects whose name contains a word
"""
import json
import sys
import tempfile
import time
import tomllib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from run import HERE, build

from triage import alerts, cli, code, deps, llm, tripwire


def run(case, edits, ai):
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp)
        build(case, folder)
        packages, _ = deps.scan(folder)
        alert, project = alerts.find(packages, [case["alert"]])[0], code.Project(folder, packages)
        result = cli.remembered(ai, alert, project, False)
        if result.verdict != "not_affected":
            return {"name": case["name"], "error": f"not cleared: {result.verdict}"}
        wire, why = tripwire.make(ai, alert, result, project, packages)
        if not wire:
            return {"name": case["name"], "error": f"no tripwire: {why}"}
        rows = []
        for edit in [{"kind": "ordinary", "file": "", "text": ""}, *edits]:   # the first one changes nothing
            files = {**tripwire.watched(project.files), **({edit["file"]: edit["text"].lstrip()} if edit["file"] else {})}
            found = tripwire.tripped(wire, packages, files)
            rows.append({"kind": edit["kind"], "file": edit["file"] or "(no change)", "went_off": bool(found), "found": [f"{p}:{n}: {t}" for p, n, t, _ in found[:4]]})
        return {"name": case["name"], "searches": [w["pattern"] for w in wire["watch"]], "edits": rows}


def main():
    words = [w.lower() for w in sys.argv[1:]]
    edits = tomllib.loads((HERE / "changes.toml").read_text())
    cases = [c for c in tomllib.loads((HERE / "cases.toml").read_text())["case"] if c["name"] in edits and (not words or any(w in c["name"].lower() for w in words))]
    ai, started = llm.connect(), time.time()
    with ThreadPoolExecutor(5) as pool:
        rows = list(pool.map(lambda c: run(c, edits[c["name"]], ai), cases))
    for r in rows:
        print(r["name"] + (f": {r['error']}" if "error" in r else ""))
        for e in r.get("edits", []):
            good = e["went_off"] == (e["kind"] == "dangerous")
            print(f"  {'ok   ' if good else 'WRONG'} {e['kind']:<10}{e['file']:<22}{'went off ' + str(e['found']) if e['went_off'] else 'quiet'}"[:230])
    every = [e for r in rows for e in r.get("edits", [])]
    bad, fine = [e for e in every if e["kind"] == "dangerous"], [e for e in every if e["kind"] == "ordinary" and e["file"] != "(no change)"]
    score = {"tripwires set": f"{sum('edits' in r for r in rows)}/{len(rows)}", "dangerous edits caught": f"{sum(e['went_off'] for e in bad)}/{len(bad)}",
             "false alarms on ordinary edits": f"{sum(e['went_off'] for e in fine)}/{len(fine)}"}
    print(score, f"{time.time() - started:.0f}s, {ai.used[0]} AI calls")
    if not words:
        (HERE / "changes.json").write_text(json.dumps({"date": time.strftime("%Y-%m-%d"), "model": ai.model, "score": score, "projects": rows}, indent=1) + "\n")


if __name__ == "__main__":
    main()

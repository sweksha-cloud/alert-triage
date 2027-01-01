"""Writes results as Markdown for people, JSON for scripts, and OpenVEX for other scanners."""
import hashlib
import json
from datetime import datetime, timezone
from pathlib import PurePosixPath
from urllib.parse import quote

TITLES = (("affected", "Fix these"), ("needs_review", "Look at these yourself"), ("not_affected", "Not a risk here"))


def cell(text):
    return str(text).replace("\n", " ").replace("<", "&lt;").replace("@", "@\u200b")


def rows(pairs):
    return [{"id": a.id, "cve": a.cve, "package": a.package.name, "version": a.package.version, "fixed_in": a.fixed, "lockfile": a.package.lockfile, "severity": a.severity,
             "exploited": a.exploited, "epss": a.likelihood, "dev_only": a.package.dev, "purl": a.package.purl, "summary": a.advisory.get("summary", ""),
             **{k: getattr(r, k) for k in ("verdict", "why", "reason", "evidence", "problems", "steps")}} for a, r in pairs]


def markdown(results, notes=(), left=0):
    count = {v: sum(r["verdict"] == v for r in results) for v, _ in TITLES}
    out = ["# Alert triage", "", f"{len(results)} alerts checked: {count['affected']} to fix, {count['needs_review']} to look at, {count['not_affected']} not a risk here."]
    if left:
        out.append(f"\n{left} less urgent alerts weren't checked. Raise `--limit` to include them.")
    out += [f"\n> {cell(n)}" for n in notes]
    for verdict, title in TITLES:
        group = [r for r in results if r["verdict"] == verdict]
        if group:
            out += ["", f"## {title}", ""]
        for r in group:
            tags = [r["severity"].lower()] + ["being exploited now"] * r["exploited"] + ["development only"] * r["dev_only"]
            out += [f"### {cell(r['package'])} {r['version']}: {cell(r['summary'].strip())}", "",
                    f"[{r['id']}](https://osv.dev/vulnerability/{r['id']}) {r['cve']} ({', '.join(tags)}). " + (f"Fixed in {r['fixed_in']}." if r["fixed_in"] else "No fixed version yet."),
                    "", cell(r["why"]), ""]
            for e in r["evidence"][:6]:
                where = f"{e['package']} " if e["kind"].startswith("package") else ""
                spot = f"`{where}{e['path']}:{e['line']}`" if e["kind"].endswith("_line") else f"no match for `{cell(e['text'])}` in {where or 'the project'}"
                out.append(f"- {spot}: {cell(e['shows'])}")
            out += [f"- Not settled: {cell(p)}" for p in r["problems"]]
            out.append("")
    return "\n".join(out) + "\n"


def sarif(results, folder=""):
    """For GitHub's Security tab. Harmless alerts are left out, so they close by themselves there."""
    rules, found = {}, []
    score = {"LOW": "3.0", "MODERATE": "5.5", "HIGH": "8.0", "CRITICAL": "9.5"}
    for r in results:
        if r["verdict"] == "not_affected":
            continue
        line = next((e for e in r["evidence"] if e["kind"] == "project_line"), {"path": r["lockfile"], "line": 1})
        fix = f"Update to {r['fixed_in']}." if r["fixed_in"] else "There is no fixed version yet."
        rules[r["id"]] = {"id": r["id"], "shortDescription": {"text": f"{r['package']}: {r['summary'].strip()}"[:900]},
                          "helpUri": f"https://osv.dev/vulnerability/{r['id']}", "properties": {"security-severity": score[r["severity"]], "tags": ["security"]}}
        lead = "" if r["verdict"] == "affected" else "Needs a person to decide. "
        found.append({"ruleId": r["id"], "level": "error" if r["verdict"] == "affected" else "warning",
                      "message": {"text": f"{lead}{r['package']} {r['version']}: {r['why']} {fix}"},
                      "locations": [{"physicalLocation": {"artifactLocation": {"uri": quote(str(PurePosixPath(folder) / line["path"]))}, "region": {"startLine": max(1, line["line"])}}}],
                      # the same alert keeps its identity when lines move
                      "partialFingerprints": {"alertTriage/v1": hashlib.sha256(f"{r['id']} {r['package']} {r['lockfile']}".encode()).hexdigest()}})
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "alert-triage", "rules": list(rules.values())}}, "results": found}]}


def openvex(results):
    """Scanners such as Trivy and Grype can read this and hide the alerts already ruled out."""
    status = {"affected": "affected", "not_affected": "not_affected", "needs_review": "under_investigation"}
    statements = []
    for r in results:
        s = {"vulnerability": {"name": r["cve"] or r["id"], "aliases": [r["id"]]}, "products": [{"@id": r["purl"]}], "status": status[r["verdict"]]}
        if r["verdict"] == "not_affected":
            s |= {"justification": r["reason"], "impact_statement": r["why"]}
        if r["verdict"] == "affected":
            s["action_statement"] = f"Update to {r['fixed_in']}" if r["fixed_in"] else "No fixed version yet"
        statements.append(s)
    body = {"@context": "https://openvex.dev/ns/v0.2.0", "author": "alert-triage (AI assisted)", "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "version": 1, "statements": statements}
    return {"@id": "https://openvex.dev/docs/public/vex-" + hashlib.sha256(json.dumps(statements).encode()).hexdigest(), **body}

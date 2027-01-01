import argparse
import hashlib
import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import agents, alerts, code, deps, llm, net, report
from .policy import NAME, Policy

VERSION = "2"   # raise this when prompts or checks change, so old saved results aren't reused


def remembered(ai, alert, project, fresh):
    """Reuse a result when the code, package and advisory are all unchanged."""
    look = hashlib.sha256(json.dumps([VERSION, ai.model, ai.effort, alert.id, alert.advisory.get("modified"), alert.package.name, alert.package.version,
                                      sorted(alert.package.parents), sorted(project.files.items())]).encode()).hexdigest()
    spot = net.CACHE / "results" / f"{look}.json"
    if spot.exists() and not fresh:
        return agents.Result(**json.loads(spot.read_text()))
    result = agents.triage(ai, alert, project)
    if not result.why.startswith("The AI step failed"):
        spot.parent.mkdir(parents=True, exist_ok=True)
        spot.write_text(json.dumps(vars(result)))
    return result


def scan(root, only=None, limit=15, dev=False, ai=None, fresh=False, say=lambda text: None, policy=None):
    packages, notes = deps.scan(root)
    if not packages:
        notes.append("No supported lockfile was found, so nothing was checked.")
    found = alerts.find(packages, only)
    skipped = [] if dev or only else [a for a in found if a.package.dev]
    if skipped:
        notes.append(f"{len(skipped)} alerts in development-only packages weren't checked. Add --dev to include them.")
        found = [a for a in found if not a.package.dev]
    policy = policy or Policy()
    accepted = [(a, policy.acceptance(a)) for a in found if policy.acceptance(a)]
    notes += [f"Accepted until {row['until']}: {a.package.name} {a.id}. {row['reason']}" for a, row in accepted]
    notes += [f"The accepted risk {i} has expired, so it's checked again." for i in policy.expired()]
    found = [a for a in found if not policy.acceptance(a)]
    chosen = found[:limit]
    say(f"{len(packages)} packages, {len(found)} alerts, checking {len(chosen)}")
    project, ai = code.Project(root, packages), ai or llm.connect()

    def one(alert):
        started = time.time()
        result = remembered(ai, alert, project, fresh)
        say(f"  {result.verdict:<13}{alert.package.name} {alert.id} ({time.time() - started:.0f}s)")
        return alert, result
    with ThreadPoolExecutor(4) as pool:
        pairs = list(pool.map(one, chosen))
    return report.rows(pairs), notes, len(found) - len(chosen), ai


def main():
    parser = argparse.ArgumentParser(prog="triage", description="Works out which dependency alerts really affect a project.")
    parser.add_argument("folder", nargs="?", default=".")
    parser.add_argument("--only", nargs="+", metavar="ID", help="check just these GHSA or CVE ids")
    parser.add_argument("--limit", type=int, default=15, help="how many alerts to check, most urgent first (15)")
    parser.add_argument("--dev", action="store_true", help="include packages only used for development")
    parser.add_argument("--list", action="store_true", help="list the alerts without using AI")
    parser.add_argument("--fresh", action="store_true", help="ignore saved results")
    parser.add_argument("--out", type=Path, help="folder for the reports (Markdown, JSON, SARIF, OpenVEX)")
    parser.add_argument("--fail-on", choices=["never", "affected", "unsettled"], help=f"when to exit with 1, instead of what {NAME} says")
    parser.add_argument("--model", default="claude-opus-5-6")
    parser.add_argument("--effort", default="medium")
    parser.add_argument("--backend", choices=["auto", "api", "claude"], default="auto")
    args = parser.parse_args()
    root = Path(args.folder).resolve()
    if not root.is_dir():
        parser.error(f"{root} isn't a folder")

    if args.list:
        packages, notes = deps.scan(root)
        for a in alerts.find(packages, args.only):
            how = "direct" if a.package.direct else "via " + ", ".join(sorted(a.package.parents))
            print(f"{a.severity:<9}{a.epss_text()}  {a.package.name} {a.package.version} ({how}{', dev' if a.package.dev else ''})  {a.id}  {a.advisory.get('summary', '').strip()[:80]}")
        print("\n".join(notes))
        return

    try:
        policy = Policy.load(root)
    except ValueError as error:
        parser.error(str(error))
    policy.fail_on = args.fail_on or policy.fail_on
    ai = llm.connect(args.backend, args.model, args.effort)
    results, notes, left, ai = scan(root, args.only, args.limit, args.dev, ai, args.fresh, say=lambda t: print(t, file=sys.stderr), policy=policy)
    text = report.markdown(results, notes, left)
    if args.out:
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out / "report.md").write_text(text)
        (args.out / "report.json").write_text(json.dumps(results, indent=1))
        (args.out / "results.sarif").write_text(json.dumps(report.sarif(results, "" if Path(args.folder).is_absolute() else args.folder), indent=1))
        (args.out / "openvex.json").write_text(json.dumps(report.openvex(results), indent=1))
    else:
        print(text)
    print(f"{ai.used[0]} AI calls, {ai.used[1]:,} tokens in, {ai.used[2]:,} out", file=sys.stderr)
    sys.exit(1 if policy.fails(results) else 0)


if __name__ == "__main__":
    main()

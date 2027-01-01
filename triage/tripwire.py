"""Keeps watching the reasons behind "not a risk".

Each cleared alert leaves a few searches behind. They need no AI, so they can run on every push.
When one finds something new, the reason may no longer hold and the alert needs another look.
"""
import json
import re
from datetime import date

from . import knowledge
from .agents import NOTE, TEXT, squash
from .code import search
from .llm import AIError, shape, untrusted

NAME = ".alert-tripwires.json"
DOCUMENT = re.compile(r"\.(md|mdx|rst)$", re.I)
TOO_MANY = 40   # a search that already matches this much would go off all the time


def watched(files):
    return {p: t for p, t in files.items() if p != NAME and not DOCUMENT.search(p)}


def matches(files, pattern):
    """Every match as path and text. Line numbers are left out, since they move."""
    look = re.compile(pattern)
    return [(path, number, line.strip()) for path, text in files.items() for number, line in enumerate(text.splitlines(), 1) if look.search(line[:2000])]


def installed(packages, name):
    """Every copy of a package, and every version of whatever brings it in."""
    copies = [p for p in packages if p.name == name]
    parents = {(p.lockfile, parent) for p in copies for parent in p.parents}
    return {(p.lockfile, f"{p.name} {p.version}") for p in copies}, {(p.lockfile, f"{p.name} {p.version}") for p in packages if (p.lockfile, p.name) in parents}


def key(wire):
    return wire["id"], wire["package"], wire["version"], wire["lockfile"]


def design(ai, alert, result, files, problems=()):
    schema = shape(watch={"type": "array", "items": shape(pattern=TEXT, means=TEXT, examples={"type": "array", "items": TEXT})},
                   keep={"type": "array", "items": shape(path=TEXT, text=TEXT, means=TEXT)})
    system = (
        "An alert about a vulnerable package was cleared for a project. Write the searches that will notice if a later edit makes that wrong.\n"
        "- watch: Python regexes, run on one line at a time over all project files. A match that isn't there today sets off an alarm. Cover every way the vulnerable part "
        "could come into use: direct calls, named and renamed imports, submodule imports, other functions that lead to it, options, settings files, templates and command lines. "
        "If the vulnerable part is already used safely, match those lines too, so that changing one of them is noticed. "
        "Ordinary use of the package's harmless parts must not match. For each, give 2 to 4 example lines of code it has to catch.\n"
        "- keep: lines in the project today that are what makes it safe, copied exactly, where removing or changing the line would open the hole. Usually there are none.\n"
        "Use 1 to 6 searches. Prefer several narrow ones over one broad one. Keep `means` under 20 words: what it would mean if this goes off. " + NOTE)
    hits = "\n".join(f"{e['kind']} {e['package']} {e['path']}:{e['line']} {e['text']} ({e['shows']})" for e in result.evidence)
    user = (f"{alert.package.name} {alert.package.version}, {alert.id}: {alert.advisory.get('summary', '')}\nCleared because: {result.reason}. {result.why}\n\n"
            + untrusted("evidence", hits) + "\n\n" + untrusted("conditions", "\n".join(result.conditions)) + "\n\n"
            + untrusted("advisory", "\n\n".join(p["text"] for p in knowledge.relevant(alert.advisory))[:12000]) + "\n\n"
            + untrusted("lines_that_name_it", "\n".join(f"{p}:{n}: {t}" for p, n, t in search(files, re.escape(alert.package.name))[0])))
    if problems:
        user += "\n\nYour last answer had these problems. Fix them:\n" + "\n".join(problems)
    return ai.ask(system, user, schema)


def faults(plan, files):
    """Tries each search out before trusting it: it has to catch its own examples and not match half the project."""
    out = []
    if not plan["watch"]:
        out.append("there has to be at least one search")
    for w in plan["watch"]:
        try:
            look = re.compile(w["pattern"])
        except re.error as error:
            out.append(f"{w['pattern']} isn't a valid regex: {error}")
            continue
        if len(w["pattern"]) > 400 or look.search(""):
            out.append(f"{w['pattern'][:80]} is too long or matches an empty line")
        out += [f"{w['pattern']} misses its own example: {e}" for e in w["examples"] if not any(look.search(line) for line in e.splitlines())]
        if not w["examples"]:
            out.append(f"{w['pattern']} has no examples")
        found = len(matches(files, w["pattern"]))
        if found > TOO_MANY:
            out.append(f"{w['pattern']} already matches {found} lines, which is too broad")
    for k in plan["keep"]:
        if len(squash(k["text"])) < 4 or squash(k["text"]) not in squash(files.get(k["path"], "")):
            out.append(f"{k['path']} doesn't contain: {k['text']}")
    return out


def make(ai, alert, result, project, packages):
    """A tripwire for a cleared alert, or None and the reason it couldn't be made."""
    files, problems = watched(project.files), []
    copies, parents = installed(packages, alert.package.name)
    for _ in range(2):
        try:
            plan = design(ai, alert, result, files, problems)
        except AIError as error:
            return None, str(error)[:200]
        problems = faults(plan, files)
        if not problems:
            return {"id": alert.id, "package": alert.package.name, "version": alert.package.version, "lockfile": alert.package.lockfile,
                    "copies": sorted(map(list, copies)), "parents": sorted(map(list, parents)), "cleared": date.today().isoformat(), "because": result.why,
                    "watch": [{"pattern": w["pattern"], "means": w["means"], "today": sorted({f"{p}: {t}" for p, _, t in matches(files, w["pattern"])})} for w in plan["watch"]],
                    "keep": plan["keep"]}, ""
    return None, "; ".join(problems)[:300]


def tripped(wire, packages, files):
    """Why this alert needs another look, as (path, line, text, reason). Empty while the reasons still hold."""
    copies, parents = installed(packages, wire["package"])
    if not copies:
        return []
    out = [(where, 0, what, "This copy wasn't there when the alert was cleared.") for where, what in sorted(copies - set(map(tuple, wire["copies"])))]
    out += [(where, 0, what, f"This brings in {wire['package']}, and nobody has checked how this version uses it.") for where, what in sorted(parents - set(map(tuple, wire["parents"])))]
    for w in wire["watch"]:
        known = set(w["today"])
        out += [(path, line, text, w["means"]) for path, line, text in matches(files, w["pattern"]) if f"{path}: {text}" not in known]
    out += [(k["path"], 0, k["text"], "This line is gone or changed. " + k["means"]) for k in wire["keep"] if squash(k["text"]) not in squash(files.get(k["path"], ""))]
    return out


def load(root):
    path = root / NAME
    if not path.is_file():
        return []
    try:
        wires = json.loads(path.read_text())["tripwires"]
        for w in wires:
            [re.compile(s["pattern"]) for s in w["watch"]]
            _ = key(w), w["because"], w["cleared"], w["copies"], w["parents"], [(k["path"], k["text"], k["means"]) for k in w["keep"]], [(s["means"], s["today"]) for s in w["watch"]]
        return wires
    except (ValueError, KeyError, TypeError, re.error) as error:
        raise ValueError(f"{NAME} can't be read: {error!r}") from error


def save(root, old, new, done):
    """Keeps the old tripwires, except the ones that are done: just checked, or the alert is gone."""
    wires = [w for w in old if not done(w)] + new
    wires.sort(key=lambda w: (w["package"], w["id"], w["version"]))
    (root / NAME).write_text(json.dumps({"about": "Made by alert-triage. Each entry is a cleared alert and what would change that.", "tripwires": wires}, indent=1) + "\n")
    return wires


def watch(root, packages, files):
    """Runs every tripwire. Returns (wire, findings) for the ones that went off, and how many there are."""
    wires, files = load(root), watched(files)
    return [(w, found) for w in wires if (found := tripped(w, packages, files))], len(wires)

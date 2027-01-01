"""Reads lockfiles into a list of installed packages and who asked for each one."""
import json
import re
import tomllib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

import yaml
from packaging.requirements import InvalidRequirement, Requirement

from . import net

NAMES = ("package-lock.json", "pnpm-lock.yaml", "poetry.lock", "uv.lock")
SKIP = {"node_modules", ".git", ".venv", "venv", "dist", "build", ".next"}
DEV_GROUPS = {"dev", "test", "tests", "lint", "docs", "typing"}   # any other group might be used in production


@dataclass
class Package:
    ecosystem: str
    name: str
    version: str
    lockfile: str
    direct: bool = False
    dev: bool = False
    parents: set = field(default_factory=set)   # names of installed packages that depend on it

    @property
    def purl(self):
        kind = "npm" if self.ecosystem == "npm" else "pypi"
        return f"pkg:{kind}/{self.name.replace('@', '%40')}@{self.version}"


def pypi_name(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def _merge(found):
    out = {}
    for p in found:
        key = (p.name, p.version)
        if key in out:
            out[key].direct |= p.direct
            out[key].dev &= p.dev
            out[key].parents |= p.parents
        else:
            out[key] = p
    return list(out.values())


def package_lock(text, where):
    data = json.loads(text)
    if "packages" not in data:
        raise ValueError("old package-lock format (run a newer npm install)")
    entries, found = data["packages"], {}

    def resolve(start, name):
        """npm looks for a package next to its parent first, then further up."""
        while True:
            path = f"{start}/node_modules/{name}" if start else f"node_modules/{name}"
            if path in entries:
                return path
            if not start:
                return None
            start = start.rpartition("node_modules/")[0].rstrip("/") if "node_modules/" in start else ""

    for path, info in entries.items():
        if "node_modules/" in path and not info.get("link") and info.get("version"):
            name = info.get("name") or path.rpartition("node_modules/")[2]
            found[path] = Package("npm", name, info["version"], where, dev=bool(info.get("dev") or info.get("devOptional")))
    for path, info in entries.items():
        for group in ("dependencies", "optionalDependencies", "peerDependencies", "devDependencies"):
            for name in info.get(group, {}):
                target = resolve(path, name)
                if target in found:
                    if path in found:
                        found[target].parents.add(found[path].name)
                    else:
                        found[target].direct = True
    return _merge(found.values())


def pnpm_lock(text, where):
    data = yaml.safe_load(text)

    def split(key):
        key = key.lstrip("/").split("(")[0]
        name, _, version = key.rpartition("@")
        return name, version

    snapshots = data.get("snapshots") or data.get("packages") or {}
    found, normal, dev = {}, set(), set()
    for key in snapshots:
        name, version = split(key)
        if name:
            found[(name, version)] = Package("npm", name, version, where, dev=True)
    links = {}
    for key, info in snapshots.items():
        links[split(key)] = [(n, str(v).split("(")[0]) for group in ("dependencies", "optionalDependencies") for n, v in (info or {}).get(group, {}).items()]
    for project in (data.get("importers") or {".": data}).values():
        for group, bucket in (("dependencies", normal), ("optionalDependencies", normal), ("devDependencies", dev)):
            for name, info in (project.get(group) or {}).items():
                version = str(info["version"] if isinstance(info, dict) else info).split("(")[0]
                if (name, version) in found:
                    found[(name, version)].direct = True
                    bucket.add((name, version))
    for parent, children in links.items():
        for child in children:
            if child in found and parent in found:
                found[child].parents.add(parent[0])
    waiting = list(normal)
    while waiting:
        key = waiting.pop()
        if key in found and found[key].dev:
            found[key].dev = False
            waiting += links.get(key, [])
    return list(found.values())


def python_lock(text, where):
    data = tomllib.loads(text)
    rows = data.get("package", [])
    found, copies = {}, {}
    for row in rows:
        name, version = pypi_name(row["name"]), row.get("version", "")
        groups = set(row.get("groups", []))   # poetry 2 says which groups need each package
        found[name, version] = Package("PyPI", name, version, where, dev=bool(groups) and groups <= DEV_GROUPS)
        copies.setdefault(name, []).append((name, version))

    def targets(needs):
        """uv names the version when there are several. Otherwise every copy counts."""
        out = []
        for need in needs if isinstance(needs, list) else [{"name": n} for n in needs]:
            keys = copies.get(pypi_name(need["name"]), [])
            out += [k for k in keys if k[1] == need.get("version")] or keys
        return out

    def extras(row, table):
        return [key for needs in row.get(table, {}).values() for key in targets(needs)]

    roots = [r for r in rows if set(r.get("source", {})) & {"virtual", "editable"}]
    links, normal, dev = {}, [], []
    for row in rows:
        key = pypi_name(row["name"]), row.get("version", "")
        links[key] = targets(row.get("dependencies", {})) + (extras(row, "optional-dependencies") if "source" in row else [])
        if row in roots:
            normal += links[key]
            for group, needs in row.get("dev-dependencies", {}).items():
                (dev if group in DEV_GROUPS else normal).extend(targets(needs))
        else:
            for child in links[key]:
                found[child].parents.add(key[0])
    for key in normal + dev:
        found[key].direct = True

    def reach(start):
        seen, waiting = set(), list(start)
        while waiting:
            key = waiting.pop()
            if key not in seen:
                seen.add(key)
                waiting += links[key]
        return seen
    for key in reach(dev) - reach(normal):
        found[key].dev = True
    for row in roots:
        found.pop((pypi_name(row["name"]), row.get("version", "")), None)
    if not roots:   # poetry.lock doesn't say which ones you asked for
        for package in found.values():
            package.direct = not package.parents
    return [p for p in found.values() if p.version]


def requirements(text, where):
    """Only exact pins. A frozen file mixes your packages with theirs, so PyPI is asked who needs what."""
    found, loose = {}, []
    for line in text.splitlines():
        line = re.split(r"\s#|\s--hash", line.strip().rstrip("\\"))[0].strip()
        if not line or line.startswith(("#", "-")):
            continue
        try:
            req = Requirement(line)
        except InvalidRequirement:
            loose.append(line)
            continue
        pins = [s.version for s in req.specifier if s.operator in ("==", "===") and "*" not in s.version]
        if pins:
            found[pypi_name(req.name)] = Package("PyPI", pypi_name(req.name), pins[0], where, direct=True, dev="dev" in where or "test" in where)
        else:
            loose.append(req.name)

    def needs(package):
        info = net.get_json(f"https://pypi.org/pypi/{package.name}/{package.version}/json", max_age=10**9) or {"info": {}}
        return package.name, [Requirement(r) for r in info["info"].get("requires_dist") or []]

    with ThreadPoolExecutor(8) as pool:
        for parent, wanted in pool.map(needs, list(found.values())):
            for req in wanted:
                child = pypi_name(req.name)
                if child in found and "extra" not in str(req.marker or ""):
                    found[child].parents.add(parent)
    return list(found.values()), loose


def scan(root):
    """All packages under a folder, plus notes about anything that couldn't be read."""
    packages, notes = [], []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or SKIP & set(path.relative_to(root).parts[:-1]):
            continue
        where = str(path.relative_to(root))
        try:
            if path.name == "package-lock.json":
                packages += package_lock(path.read_text(), where)
            elif path.name == "pnpm-lock.yaml":
                packages += pnpm_lock(path.read_text(), where)
            elif path.name in ("poetry.lock", "uv.lock"):
                packages += python_lock(path.read_text(), where)
            elif re.fullmatch(r"requirements[\w.-]*\.txt", path.name):
                got, loose = requirements(path.read_text(), where)
                packages += got
                if loose:
                    notes.append(f"{where}: {len(loose)} not pinned to an exact version, so not checked ({', '.join(loose[:6])})")
            elif path.name in ("yarn.lock", "Pipfile.lock", "go.mod", "Cargo.lock", "Gemfile.lock"):
                notes.append(f"{where}: this kind of file isn't supported")
        except (ValueError, KeyError, yaml.YAMLError) as error:
            notes.append(f"{where}: couldn't be read ({error})")
    return packages, notes

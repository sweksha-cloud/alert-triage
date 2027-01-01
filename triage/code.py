"""Read-only tools for looking through a project and the source of its packages."""
import io
import os
import re
import shutil
import subprocess
import tarfile
import zipfile
from pathlib import Path

from . import net

SKIP = {"node_modules", ".git", ".venv", "venv", "dist", "build", ".next", "__pycache__", "coverage"}
SECRET = re.compile(r"(^|/)(\.env(\..*)?|.*\.(pem|key|p12|pfx|keystore)|id_(rsa|ed25519).*|credentials.*|\.npmrc|\.netrc|\.pypirc)$", re.I)
NOT_CODE = re.compile(r"\.(png|jpe?g|gif|ico|svg|pdf|woff2?|ttf|mp[34]|mov|zip|gz|map|min\.js|min\.css|csv|sqlite|db|ipynb)$"
                      r"|(^|/)(package-lock\.json|pnpm-lock\.yaml|yarn\.lock|poetry\.lock|uv\.lock|\.alert-tripwires\.json)$", re.I)
SHOWN = 50


def search(files, pattern, only=""):
    """Returns matches as (path, line number, text), and whether any were left out. A broken pattern raises re.error."""
    look = re.compile(pattern)
    hits = []
    for path, text in files.items():
        if only and only not in path:
            continue
        for number, line in enumerate(text.splitlines(), 1):
            if look.search(line[:2000]):
                hits.append((path, number, line.strip()[:240]))
                if len(hits) > SHOWN:
                    return hits[:SHOWN], True
    return hits, False


class Project:
    def __init__(self, root, packages=()):
        self.root, self.files = Path(root).resolve(), {}
        self.installed = {}
        for p in packages:
            self.installed.setdefault(p.name, {}).setdefault(p.version, p)
        for path in self._paths():
            if SECRET.search(path) or NOT_CODE.search(path) or SKIP & set(Path(path).parts[:-1]):
                continue
            full = (self.root / path).resolve()
            # a link that points outside the project isn't followed
            if full.is_file() and full.is_relative_to(self.root) and not SECRET.search(str(full)) and full.stat().st_size < 1_000_000:
                self.files[path] = full.read_text(errors="replace")
        self._sources = {}

    def _paths(self):
        # a project's own git settings can start programs, so that one is turned off
        if shutil.which("git"):
            done = subprocess.run(["git", "-c", "core.fsmonitor=false", "-c", f"safe.directory={self.root}", "-C", str(self.root), "ls-files", "-coz", "--exclude-standard"], capture_output=True)
            if done.returncode == 0:
                return [os.fsdecode(path) for path in done.stdout.split(b"\0") if path]
        return [str(p.relative_to(self.root)) for p in self.root.rglob("*") if p.is_file()]

    def source(self, name, version=None):
        """Published files of an installed package, read in memory and never run or unpacked to disk.

        When several versions are installed, each path starts with its version.
        """
        copies = self.installed.get(name, {})
        if not copies or (version and version not in copies):
            return None
        files = {}
        for v in [version] if version else copies:
            if (name, v) not in self._sources:
                self._sources[name, v] = download(copies[v])
            if self._sources[name, v] is None:
                return None
            files |= {f"{v}/{p}" if len(copies) > 1 else p: t for p, t in self._sources[name, v].items()}
        return files

    def import_names(self, package):
        if package.ecosystem == "npm":
            return [package.name]
        files = self.source(package.name, package.version) or {}
        if len(self.installed.get(package.name, {})) > 1:
            files = {p.partition("/")[2]: t for p, t in files.items()}
        listed = next((t.split() for p, t in files.items() if p.endswith("top_level.txt")), [])
        tops = {p.split("/")[0].removesuffix(".py") for p in files if p.endswith(".py")}
        names = [n for n in listed or sorted(tops) if n.isidentifier() and n not in ("tests", "test", "setup", "docs", "examples")]
        return names[:8] or [package.name.replace("-", "_")]

    def imports(self, package):
        names = "|".join(re.escape(n) for n in self.import_names(package))
        if package.ecosystem == "npm":
            pattern = rf"""(from|require\(|import\(|import)\s*['"`]({names})(/[^'"`]*)?['"`]"""
        else:
            pattern = rf"^\s*(from|import)\s+(.*,\s*)?({names})\b|import_module\(['\"]({names})\b"
        return search(self.files, pattern)


def download(package):
    if package.ecosystem == "npm":
        blob = net.get(f"https://registry.npmjs.org/{package.name}/-/{package.name.split('/')[-1]}-{package.version}.tgz", max_age=10**9)
    else:
        info = net.get_json(f"https://pypi.org/pypi/{package.name}/{package.version}/json", max_age=10**9) or {"urls": []}
        kinds = sorted(info["urls"], key=lambda u: (u["packagetype"] != "bdist_wheel", u["size"]))
        blob = net.get(kinds[0]["url"], max_age=10**9) if kinds else None
    if not blob:
        return None
    files, total = {}, 0

    def keep(path, size, read):
        nonlocal total
        if size < 1_500_000 and total < 60_000_000 and not NOT_CODE.search(path) and re.search(r"\.(py|js|cjs|mjs|ts|json|txt|cfg|toml|md)$", path):
            total += size
            files[path] = read().decode(errors="replace")
    if blob[:2] == b"PK":
        with zipfile.ZipFile(io.BytesIO(blob)) as z:
            for item in z.infolist():
                keep(item.filename, item.file_size, lambda: z.read(item))
    else:
        with tarfile.open(fileobj=io.BytesIO(blob)) as t:
            for item in t:
                if item.isfile():
                    keep(item.name.partition("/")[2] or item.name, item.size, lambda: t.extractfile(item).read())
    return files

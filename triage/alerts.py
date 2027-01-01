"""Finds known vulnerabilities for installed packages and how urgent each one is."""
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from . import net
from .deps import Package

OSV = "https://api.osv.dev/v1"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
LEVELS = ["LOW", "MODERATE", "HIGH", "CRITICAL"]


@dataclass
class Alert:
    id: str
    package: Package
    advisory: dict
    severity: str
    fixed: str = ""
    exploited: bool = False      # on CISA's list of vulnerabilities attackers are using
    likelihood: float = 0.0      # EPSS: chance of exploitation in the next 30 days

    @property
    def cve(self):
        return next((a for a in self.advisory.get("aliases", []) if a.startswith("CVE")), "")

    def epss_text(self):
        return "EXPLOITED" if self.exploited else f"{self.likelihood:>8.1%} "

    @property
    def order(self):
        return (-self.exploited, self.package.dev, -LEVELS.index(self.severity), -self.likelihood)


def severity(advisory):
    level = str(advisory.get("database_specific", {}).get("severity", "")).upper()
    level = {"MEDIUM": "MODERATE"}.get(level, level)
    return level if level in LEVELS else "HIGH"   # unknown counts as high, so it isn't overlooked


def fixed_version(advisory, package):
    """The first fixed release above the installed one."""
    def number(version):
        return [int(n) for n in re.findall(r"\d+", version)[:3]]
    fixes = [event["fixed"] for affected in advisory.get("affected", []) if affected["package"]["name"].lower() == package.name.lower()
             for r in affected.get("ranges", []) if r["type"] != "GIT" for event in r["events"] if "fixed" in event]
    return min((f for f in fixes if number(f) > number(package.version)), key=number, default="")


def find(packages, only=None):
    """Every alert, most urgent first. `only` keeps alerts with these GHSA or CVE ids."""
    ids = {}
    for start in range(0, len(packages), 500):
        batch = packages[start:start + 500]
        body = {"queries": [{"package": {"ecosystem": p.ecosystem, "name": p.name}, "version": p.version} for p in batch]}
        for package, result in zip(batch, net.get_json(f"{OSV}/querybatch", body, 3600)["results"], strict=True):
            for vuln in result.get("vulns", []):
                ids.setdefault(vuln["id"], []).append(package)
            if result.get("next_page_token"):
                raise RuntimeError(f"too many advisories for {package.name}")

    # OSV lists the same problem under several ids. The GitHub one has the best text.
    with ThreadPoolExecutor(8) as pool:
        advisories = dict(zip(ids, pool.map(lambda i: net.get_json(f"{OSV}/vulns/{i}", max_age=3600), ids), strict=True))
    alerts, taken = [], set()
    for vuln_id in sorted(ids, key=lambda i: not i.startswith("GHSA")):
        advisory = advisories[vuln_id]
        if not advisory or advisory.get("withdrawn"):
            continue
        names = {vuln_id, *advisory.get("aliases", [])}
        for package in ids[vuln_id]:
            spot = (package.name, package.version, package.lockfile)
            if any((spot, n) in taken for n in names):
                continue
            taken |= {(spot, n) for n in names}
            if only is None or names & set(only):
                alerts.append(Alert(vuln_id, package, advisory, severity(advisory), fixed_version(advisory, package)))

    cves = sorted({a.cve for a in alerts if a.cve})
    known = {v["cveID"] for v in (net.get_json(KEV) or {"vulnerabilities": []})["vulnerabilities"]} if cves else set()
    chance = {}
    for start in range(0, len(cves), 80):
        rows = net.get_json("https://api.first.org/data/v1/epss?cve=" + ",".join(cves[start:start + 80])) or {"data": []}
        chance.update({r["cve"]: float(r["epss"]) for r in rows["data"]})
    for alert in alerts:
        alert.exploited, alert.likelihood = alert.cve in known, chance.get(alert.cve, 0.0)
    return sorted(alerts, key=lambda a: a.order)

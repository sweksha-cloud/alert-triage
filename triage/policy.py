"""Reads .alert-triage.toml: when a build should fail, and which risks were accepted and until when."""
import tomllib
from datetime import date

from .alerts import LEVELS

NAME = ".alert-triage.toml"
FAIL_ON = {"never": set(), "affected": {"affected"}, "unsettled": {"affected", "needs_review"}}


class Policy:
    def __init__(self, data=None, today=None):
        data, self.today = data or {}, today or date.today()
        unknown = set(data) - {"fail_on", "min_severity", "accept"}
        if unknown:
            raise ValueError(f"{NAME}: unknown setting {', '.join(sorted(unknown))}")
        self.fail_on, self.level = data.get("fail_on", "affected"), str(data.get("min_severity", "LOW")).upper()
        if self.fail_on not in FAIL_ON or self.level not in LEVELS:
            raise ValueError(f"{NAME}: fail_on is one of {', '.join(FAIL_ON)}, and min_severity is one of {', '.join(LEVELS)}")
        self.accepted = {}
        for row in data.get("accept", []):
            if not row.get("id") or not str(row.get("reason", "")).strip() or type(row.get("until")) is not date:
                raise ValueError(f"{NAME}: every accepted risk needs an id, a reason and an until date")
            self.accepted[row["id"].upper()] = row

    @classmethod
    def load(cls, root):
        path = root / NAME
        try:
            return cls(tomllib.loads(path.read_text()) if path.is_file() else {})
        except tomllib.TOMLDecodeError as error:
            raise ValueError(f"{NAME}: {error}") from error

    def acceptance(self, alert):
        """The accepted entry for an alert, or None once its date has passed."""
        row = self.accepted.get(alert.id.upper()) or self.accepted.get(alert.cve.upper() or "-")
        return row if row and row["until"] >= self.today else None

    def expired(self):
        return [i for i, row in self.accepted.items() if row["until"] < self.today]

    def fails(self, results):
        """Results that should fail the build. A hole being used by attackers counts at any severity."""
        return [r for r in results if r["verdict"] in FAIL_ON[self.fail_on]
                and (r["exploited"] or LEVELS.index(r["severity"]) >= LEVELS.index(self.level))]

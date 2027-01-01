"""Lets a coding assistant ask about alerts while you work.

claude mcp add alert-triage -- /path/to/.venv/bin/python -m triage.mcp_server /path/to/project
"""
import sys
from pathlib import Path

from mcp.server.mcpserver import MCPServer

from . import alerts, cli, deps, report

ROOT = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
server = MCPServer("alert-triage")


@server.tool()
def list_alerts() -> str:
    """List known vulnerabilities in this project's installed packages, most urgent first. Fast, no AI."""
    packages, notes = deps.scan(ROOT)
    rows = [f"{a.id} {a.severity} {a.package.name} {a.package.version}{' (dev)' if a.package.dev else ''}: {a.advisory.get('summary', '').strip()}" for a in alerts.find(packages)]
    return "\n".join(rows + notes) or "No known vulnerabilities."


@server.tool()
def check_alert(alert_id: str) -> str:
    """Investigate whether one alert (a GHSA or CVE id) really affects this project. Takes about a minute."""
    results, notes, _, _ = cli.scan(ROOT, only=[alert_id])
    return report.markdown(results, notes) if results else f"{alert_id} doesn't match any installed package."


if __name__ == "__main__":
    server.run()

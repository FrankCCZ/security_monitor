"""Installed and loaded system timers, independent of service availability."""
from security_monitor.collectors.common import ParsedOutput
from security_monitor.models import CollectorResult, Status

COMMAND = ("systemctl", "list-units", "--plain", "--type=timer", "--all", "--no-legend", "--no-pager")
FILES_COMMAND = ("systemctl", "list-unit-files", "--type=timer", "--no-legend", "--no-pager")


def parse(units: str, files: str) -> ParsedOutput:
    rows = {}
    for line in files.splitlines():
        if not line.strip():
            continue
        parts = line.split()
        if len(parts) not in (2, 3) or not parts[0].endswith(".timer") or parts[0] in rows:
            return ParsedOutput.invalid()
        rows[parts[0]] = {"unit": parts[0], "file_state": parts[1], "active": None, "sub": None}
    seen = set()
    for line in units.splitlines():
        if not line.strip():
            continue
        parts = line.split(None, 4)
        if len(parts) < 4 or not parts[0].endswith(".timer") or parts[0] in seen:
            return ParsedOutput.invalid()
        seen.add(parts[0])
        row = rows.setdefault(parts[0], {"unit": parts[0], "file_state": None})
        row.update(load=parts[1], active=parts[2], sub=parts[3])
    return ParsedOutput({"timers": [rows[name] for name in sorted(rows)]})


def collect(runner):
    units, files = runner.run(COMMAND), runner.run(FILES_COMMAND)
    for result in (units, files):
        if not result.ok:
            return CollectorResult("timers", Status.UNKNOWN, error=result.error or "command_failed")
    parsed = parse(units.stdout, files.stdout)
    return CollectorResult("timers", Status.OK, parsed.facts) if parsed.valid else CollectorResult("timers", Status.UNKNOWN, error=parsed.error)

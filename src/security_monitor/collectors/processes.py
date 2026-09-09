from security_monitor.collectors.common import ParsedOutput, command_collector
from security_monitor.runner import CommandRunner

COMMAND = ("ps", "-eo", "pid=,comm=")


def parse(text: str) -> ParsedOutput:
    rows = []
    for line in text.splitlines():
        if not line.strip():
            continue
        parts = line.strip().split(None, 1)
        if len(parts) != 2 or not parts[0].isdigit() or not parts[1]:
            return ParsedOutput.invalid()
        rows.append({"pid": int(parts[0]), "name": parts[1][:128]})
    if not rows:
        return ParsedOutput.invalid("empty_output")
    return ParsedOutput({"processes": sorted(rows, key=lambda x: x["pid"])})


def collect(runner: CommandRunner):
    return command_collector("processes", runner, COMMAND, parse)

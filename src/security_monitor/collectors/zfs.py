from security_monitor.collectors.common import ParsedOutput, command_collector
from security_monitor.runner import CommandRunner

COMMAND = ("zpool", "list", "-H", "-o", "name,health,capacity")


def parse(text: str) -> ParsedOutput:
    rows = []
    for line in text.splitlines():
        if not line.strip():
            continue
        parts = line.split()
        if len(parts) != 3 or not parts[2].endswith("%"):
            return ParsedOutput.invalid()
        try:
            capacity = int(parts[2][:-1])
            if not 0 <= capacity <= 100:
                return ParsedOutput.invalid()
            rows.append({"name": parts[0][:128], "health": parts[1].upper()[:32], "capacity_percent": capacity})
        except ValueError:
            return ParsedOutput.invalid()
    return ParsedOutput({"pools": sorted(rows, key=lambda x: x["name"])})


def collect(runner: CommandRunner):
    return command_collector("zfs", runner, COMMAND, parse)

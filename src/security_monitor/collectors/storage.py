from security_monitor.collectors.common import ParsedOutput, command_collector
from security_monitor.runner import CommandRunner

COMMAND = ("df", "-P")


def parse(text: str) -> ParsedOutput:
    rows = []
    lines = [line for line in text.splitlines() if line.strip()]
    if not lines or lines[0].split() != ["Filesystem", "1024-blocks", "Used", "Available", "Capacity", "Mounted", "on"]:
        return ParsedOutput.invalid()
    for line in lines[1:]:
        parts = line.split()
        if len(parts) != 6 or not parts[4].endswith("%"):
            return ParsedOutput.invalid()
        try:
            blocks, used, available = int(parts[1]), int(parts[2]), int(parts[3])
            percent = int(parts[4][:-1])
            if min(blocks, used, available) < 0 or not 0 <= percent <= 100:
                return ParsedOutput.invalid()
            rows.append({"filesystem": parts[0][:256], "blocks_kib": blocks, "used_kib": used, "available_kib": available, "used_percent": percent, "mountpoint": parts[5][:256]})
        except ValueError:
            return ParsedOutput.invalid()
    if not rows:
        return ParsedOutput.invalid("empty_output")
    return ParsedOutput({"filesystems": sorted(rows, key=lambda x: x["mountpoint"])})


def collect(runner: CommandRunner):
    return command_collector("storage", runner, COMMAND, parse)

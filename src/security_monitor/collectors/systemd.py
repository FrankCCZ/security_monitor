from security_monitor.collectors.common import ParsedOutput, command_collector
from security_monitor.runner import CommandRunner

COMMAND = ("systemctl", "list-units", "--plain", "--type=service", "--all", "--no-legend", "--no-pager")


def parse(text: str) -> ParsedOutput:
    services = []
    for line in text.splitlines():
        if not line.strip():
            continue
        parts = line.split(None, 4)
        if len(parts) < 4 or not parts[0].endswith(".service"):
            return ParsedOutput.invalid()
        services.append({"unit": parts[0], "load": parts[1], "active": parts[2], "sub": parts[3]})
    return ParsedOutput({"services": sorted(services, key=lambda x: x["unit"])})


def collect(runner: CommandRunner):
    return command_collector("systemd", runner, COMMAND, parse)

"""Effective loaded service configuration; command arguments are stored only as hashes."""
import hashlib
import re

from security_monitor.collectors.common import ParsedOutput, command_collector

COMMAND = ("systemctl", "show", "--all", "--no-pager", "--property=Id,LoadState,User,Group,SupplementaryGroups,ExecStart", "*.service")
FIELDS = {"Id", "LoadState", "User", "Group", "SupplementaryGroups", "ExecStart"}
EXEC = re.compile(r"\{ (path=.*? ; argv\[\]=.*? ; ignore_errors=(?:yes|no)) ; start_time=\[[^\]]*\] ; stop_time=\[[^\]]*\] ; pid=\d+ ; code=[^;]* ; status=[^}]* \}")


def parse(text: str) -> ParsedOutput:
    rows = {}
    for block in re.split(r"\n\s*\n", text.strip()):
        if not block:
            continue
        fields = {}
        for line in block.splitlines():
            key, separator, value = line.partition("=")
            if not separator or key not in FIELDS or (key in fields and key != "ExecStart"):
                return ParsedOutput.invalid()
            fields[key] = (fields[key] + " " + value) if key == "ExecStart" and key in fields else value
        if not {"Id", "LoadState"} <= fields.keys() or not fields["Id"].endswith(".service") or fields["Id"] in rows:
            return ParsedOutput.invalid()
        # Unloaded/masked units have no effective Service properties to compare.
        if fields["LoadState"] != "loaded":
            continue
        # systemctl omits an empty ExecStart array even with --all, and emits
        # one ExecStart= line per command for multi-command oneshot services.
        fields.setdefault("ExecStart", "")
        if fields.keys() != FIELDS:
            return ParsedOutput.invalid()
        value = fields["ExecStart"]
        commands = []
        while value:
            match = EXEC.match(value)
            if not match:
                return ParsedOutput.invalid()
            commands.append(match[1])
            value = value[match.end():].lstrip()
        rows[fields["Id"]] = {
            "User": fields["User"] or "root",
            "Group": fields["Group"],
            "SupplementaryGroups": " ".join(sorted(set(fields["SupplementaryGroups"].split()))),
            "ExecStart": hashlib.sha256("\n".join(commands).encode()).hexdigest(),
        }
    if not rows:
        return ParsedOutput.invalid("empty_output")
    return ParsedOutput({"units": dict(sorted(rows.items()))})


def collect(runner):
    return command_collector("systemd_config", runner, COMMAND, parse)

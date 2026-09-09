import json
from pathlib import Path
from typing import Sequence
from security_monitor.runner import RunResult
from security_monitor.collectors import systemd_config, timers

EXACT_NAMES = {systemd_config.COMMAND: "systemd-config.txt", timers.COMMAND: "timers.txt", timers.FILES_COMMAND: "timer-files.txt"}

NAMES = {"systemctl": "systemd.txt", "ss": "listeners.txt", "ps": "processes.txt", "df": "storage.txt", "zpool": "zfs.txt", "apt": "updates.txt",
         "getent passwd": "accounts.txt", "getent group": "groups.txt"}


class FixtureRunner:
    """Offline runner for deterministic dry-runs; executes no host command."""

    def __init__(self, directory: Path):
        self.directory = directory
        path = directory / "failures.json"
        self.failures = json.loads(path.read_text()) if path.exists() else {}

    def run(self, argv: Sequence[str]) -> RunResult:
        name = argv[0]
        if name in self.failures:
            return RunResult(False, error=str(self.failures[name]))
        # Keyed on the first two words where one binary answers more than one question,
        # as getent does; everything else still keys on the binary alone.
        filename = EXACT_NAMES.get(tuple(argv)) or NAMES.get(" ".join(argv[:2])) or NAMES.get(name)
        if not filename:
            return RunResult(False, error="command_not_allowed")
        try:
            return RunResult(True, (self.directory / filename).read_text(), returncode=0)
        except (OSError, PermissionError):
            return RunResult(False, error="missing_fixture")

from __future__ import annotations

import os
import selectors
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, Sequence

ALLOWED_COMMANDS = frozenset({
    ("systemctl", "show", "--all", "--no-pager", "--property=Id,LoadState,User,Group,SupplementaryGroups,ExecStart", "*.service"),
    ("systemctl", "list-units", "--plain", "--type=timer", "--all", "--no-legend", "--no-pager"),
    ("systemctl", "list-unit-files", "--type=timer", "--no-legend", "--no-pager"),
    ("systemctl", "list-units", "--plain", "--type=service", "--all", "--no-legend", "--no-pager"),
    ("ss", "-H", "-lntu", "-e"),
    ("ps", "-eo", "pid=,comm="),
    ("df", "-P"),
    ("zpool", "list", "-H", "-o", "name,health,capacity"),
    ("apt", "list", "--upgradable"),
    ("getent", "passwd"),
    ("getent", "group"),
})
SAFE_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
TRUSTED_EXECUTABLE_DIRS = frozenset({Path("/usr/bin"), Path("/usr/sbin")})
EXECUTABLE_CANDIDATES: dict[str, tuple[str, ...]] = {
    "systemctl": ("/usr/bin/systemctl", "/bin/systemctl"),
    "ss": ("/usr/bin/ss", "/usr/sbin/ss", "/bin/ss", "/sbin/ss"),
    "ps": ("/usr/bin/ps", "/bin/ps"),
    "df": ("/usr/bin/df", "/bin/df"),
    "zpool": ("/usr/sbin/zpool", "/sbin/zpool"),
    "apt": ("/usr/bin/apt",),
    "getent": ("/usr/bin/getent", "/bin/getent"),
}


def _resolve_executable(name: str) -> str | None:
    for candidate in EXECUTABLE_CANDIDATES.get(name, ()):
        try:
            resolved = Path(candidate).resolve(strict=True)
        except OSError:
            continue
        if resolved.parent in TRUSTED_EXECUTABLE_DIRS and resolved.is_file() and os.access(resolved, os.X_OK):
            return str(resolved)
    return None


@dataclass(frozen=True)
class RunResult:
    ok: bool
    stdout: str = ""
    stderr: str = ""
    returncode: int | None = None
    error: str | None = None


class CommandRunner(Protocol):
    def run(self, argv: Sequence[str]) -> RunResult: ...


class SafeRunner:
    """Run exact allowlisted commands without a shell and with bounded output."""

    def __init__(self, timeout: float = 10.0, output_limit: int = 256_000):
        if timeout <= 0 or output_limit <= 0:
            raise ValueError("timeout and output_limit must be positive")
        self.timeout, self.output_limit = timeout, output_limit

    def run(self, argv: Sequence[str]) -> RunResult:
        command = tuple(argv)
        if command not in ALLOWED_COMMANDS:
            return RunResult(False, error="command_not_allowed")
        executable = _resolve_executable(command[0])
        if executable is None:
            return RunResult(False, error="missing_binary")
        process = None
        selector = selectors.DefaultSelector()
        chunks: dict[str, list[bytes]] = {"stdout": [], "stderr": []}
        total, started = 0, time.monotonic()
        try:
            process = subprocess.Popen(
                [executable, *command[1:]], stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=False,
                env={"PATH": SAFE_PATH, "LC_ALL": "C"},
            )
            assert process.stdout is not None and process.stderr is not None
            for stream, name in ((process.stdout, "stdout"), (process.stderr, "stderr")):
                os.set_blocking(stream.fileno(), False)
                selector.register(stream, selectors.EVENT_READ, name)
            while selector.get_map():
                remaining = self.timeout - (time.monotonic() - started)
                if remaining <= 0:
                    process.kill(); process.wait()
                    return RunResult(False, error="timeout")
                events = selector.select(min(remaining, 0.1))
                if not events and process.poll() is not None:
                    events = [(key, selectors.EVENT_READ) for key in list(selector.get_map().values())]
                for key, _ in events:
                    data = os.read(key.fileobj.fileno(), min(65_536, self.output_limit - total + 1))
                    if not data:
                        selector.unregister(key.fileobj)
                        continue
                    total += len(data)
                    if total > self.output_limit:
                        process.kill(); process.wait()
                        return RunResult(False, error="output_limit")
                    chunks[key.data].append(data)
            try:
                returncode = process.wait(timeout=max(0, self.timeout - (time.monotonic() - started)))
            except subprocess.TimeoutExpired:
                process.kill(); process.wait()
                return RunResult(False, error="timeout")
            stdout = b"".join(chunks["stdout"]).decode("utf-8", "replace")
            stderr = b"".join(chunks["stderr"]).decode("utf-8", "replace")
            if returncode != 0:
                return RunResult(False, stdout, stderr, returncode, "nonzero_exit")
            return RunResult(True, stdout, stderr, returncode)
        except PermissionError:
            return RunResult(False, error="permission_denied")
        except OSError:
            return RunResult(False, error="execution_error")
        finally:
            selector.close()
            if process is not None:
                if process.poll() is None:
                    process.kill(); process.wait()
                if process.stdout is not None:
                    process.stdout.close()
                if process.stderr is not None:
                    process.stderr.close()

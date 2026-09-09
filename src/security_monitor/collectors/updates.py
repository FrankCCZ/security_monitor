import os
from security_monitor.collectors.common import ParsedOutput, command_collector
from security_monitor.models import CollectorResult, Status
from security_monitor.runner import CommandRunner

COMMAND = ("apt", "list", "--upgradable")
REBOOT_REQUIRED_PATH = "/run/reboot-required"
RUN_DIRECTORY = "/run"


def _is_security(pockets: list[str]) -> bool:
    """Whether any of the pockets a package can be upgraded from is the security one.

    Named `<codename>-security` on Ubuntu and Debian alike, so the suffix is the test
    rather than a list of codenames that would go stale with the next release.

    A caveat that belongs in the open: Ubuntu publishes a security fix to `-security`
    and copies it to `-updates`, and a package already upgradable from `-updates` can
    therefore show only that pocket. This finds what apt calls security, not everything
    that fixes a vulnerability.
    """
    return any(pocket == "security" or pocket.endswith("-security") for pocket in pockets)


def parse(text: str) -> ParsedOutput:
    """Upgradable packages, keeping the pocket each one comes from.

    The pocket used to be thrown away on the first line of the parser — `split("/")[0]`
    left the bare package name — so the one thing worth knowing about an update, whether
    it is a security fix, was gone before any rule could look. It is a list rather than a
    single value because apt prints several, comma separated, when the same version is
    available from more than one source. Each reported pocket is preserved.
    """
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines or lines[0].lower() != "listing...":
        return ParsedOutput.invalid()
    pockets_by_package: dict[str, set[str]] = {}
    for line in lines[1:]:
        parts = line.split()
        if len(parts) < 6 or "/" not in parts[0] or "[upgradable from:" not in line or not line.endswith("]"):
            return ParsedOutput.invalid()
        package, _, pocket_field = parts[0].partition("/")
        if not package:
            return ParsedOutput.invalid()
        pockets_by_package.setdefault(package[:128], set()).update(pocket for pocket in pocket_field.split(",") if pocket)
    packages = sorted(pockets_by_package)
    security = [{"name": name, "pockets": sorted(pockets_by_package[name])} for name in packages if _is_security(pockets_by_package[name])]
    return ParsedOutput({"upgradable_count": len(packages), "packages": packages[:200], "security_packages": security[:200], "security_count": len(security)})


def reboot_required(path: str = REBOOT_REQUIRED_PATH, run_directory: str = RUN_DIRECTORY) -> bool | None:
    """Whether the system says a reboot is pending, or None when it could not be asked.

    The answer is the mere existence of a file that the package tooling drops in `/run`.
    That makes a missing file ambiguous: it means "no reboot needed" on a host that can
    read `/run`, and nothing at all on one that cannot — and the unit runs under a
    sandbox, which is exactly where a directory quietly stops being reachable. So `/run`
    itself is checked first, and an unreachable one gives None rather than a confident
    False. Reported in `latest.json`, where `false` and `null` can be told apart by
    anyone wondering whether the sandbox is in the way.
    """
    try:
        if not os.path.isdir(run_directory):
            return None
        return os.path.exists(path)
    except OSError:
        return None


def collect(runner: CommandRunner) -> CollectorResult:
    result = command_collector("updates", runner, COMMAND, parse)
    if result.status != Status.OK:
        return result
    return CollectorResult("updates", Status.OK, dict(result.facts, reboot_required=reboot_required()))

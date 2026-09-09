from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from security_monitor.models import CollectorResult, Status
from security_monitor.runner import CommandRunner


@dataclass(frozen=True)
class ParsedOutput:
    facts: dict[str, Any]
    valid: bool = True
    error: str | None = None

    @classmethod
    def invalid(cls, error: str = "invalid_output") -> "ParsedOutput":
        return cls({}, False, error)


def command_collector(name: str, runner: CommandRunner, argv: tuple[str, ...], parser: Callable[[str], ParsedOutput]) -> CollectorResult:
    try:
        result = runner.run(argv)
        if not result.ok:
            return CollectorResult(name, Status.UNKNOWN, error=result.error or "command_failed")
        parsed = parser(result.stdout)
        if not isinstance(parsed, ParsedOutput) or not parsed.valid:
            error = parsed.error if isinstance(parsed, ParsedOutput) else "invalid_parser_contract"
            return CollectorResult(name, Status.UNKNOWN, error=error or "invalid_output")
        return CollectorResult(name, Status.OK, parsed.facts)
    except (OSError, PermissionError, ValueError, IndexError):
        return CollectorResult(name, Status.UNKNOWN, error="collector_error")

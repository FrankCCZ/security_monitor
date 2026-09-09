import argparse
import json
import sys
from pathlib import Path
from security_monitor.config import load, webhook_from_environment
from security_monitor.fixture_runner import FixtureRunner
from security_monitor.locking import StateLocked
from security_monitor.orchestration import run_monitor
from security_monitor.runner import SafeRunner


def parser() -> argparse.ArgumentParser:
    value = argparse.ArgumentParser(description="Local read-only security monitor")
    value.add_argument("--config", type=Path)
    value.add_argument("--state-dir", type=Path)
    value.add_argument("--fixture", type=Path, help="Offline fixture directory; no host commands")
    return value


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        config = load(args.config); state_dir = args.state_dir or config.state_dir
        runner = FixtureRunner(args.fixture) if args.fixture else SafeRunner(config.timeout, config.output_limit)
        discord_enabled = config.discord_enabled and args.fixture is None
        webhook = webhook_from_environment() if discord_enabled else None
        report = run_monitor(runner, state_dir, discord_enabled, webhook, config.discord_timeout)
        print(json.dumps({"run_id": report["run_id"], "highest_severity": report["highest_severity"], "unknown_collectors": [name for name, item in report["collectors"].items() if item["status"] == "UNKNOWN"], "json_report": str(state_dir / "latest.json"), "markdown_report": str(state_dir / "latest.md")}, sort_keys=True))
        return 0
    except StateLocked as exc:
        # Its own exit code, and not 0: this run did not happen. Reporting success would
        # tell the deploy check and systemd that a run they can trust just finished,
        # when the reports on disk still describe an earlier one.
        print(f"security-monitor: {exc}; this run did nothing", file=sys.stderr); return 3
    except (OSError, ValueError, TypeError, AttributeError, json.JSONDecodeError) as exc:
        print(f"security-monitor: {type(exc).__name__}: {exc}", file=sys.stderr); return 2


if __name__ == "__main__":
    raise SystemExit(main())

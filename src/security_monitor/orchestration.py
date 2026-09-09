from __future__ import annotations

import platform
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from security_monitor import collectors
from security_monitor.baseline import BaselinePlan, commit as commit_baseline, prepare as prepare_baseline
from security_monitor.delivery import deliver
from security_monitor.locking import exclusive
from security_monitor.models import SEVERITY_RANK, CollectorResult, Severity, Status
from security_monitor.reporting import read_latest, undelivered, write_reports
from security_monitor.rules import evaluate, summary
from security_monitor.runner import CommandRunner


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def run_monitor(runner: CommandRunner, state_dir: Path, discord_enabled: bool = False, webhook_url: str | None = None, discord_timeout: float = 5.0, delivery_opener: Any = None) -> dict[str, Any]:
    # Raises StateLocked when another run already holds the directory. Refusing before
    # the collectors is deliberate: a run that cannot write its result has no business
    # reading the host either.
    with exclusive(state_dir):
        return _run(runner, state_dir, discord_enabled, webhook_url, discord_timeout, delivery_opener)


def _commit(path: Path, plan: BaselinePlan) -> bool:
    """Adopt the run's baseline, once the local report describing it is on disk.

    The order is the point. A finding about a set — a listener that appeared, an account
    added to `docker` — is reported on the one run where the set changes, and never
    again, because the next run compares against a baseline that already contains it.
    Writing that baseline before the report meant a failed report write threw the only
    telling away: the state was adopted, the diff went nowhere, and the monitor went
    quiet about a change it had genuinely seen. Nothing looked broken afterwards, which
    is what makes it the bad kind of bug. `render_markdown()` is the realistic trigger,
    not a full disk — it walks findings from every rule, so a rule that one day emits a
    shape it does not expect turns into an exception between the two writes.

    The commit sits **after** the local report and **before** the Discord attempt, which
    is a deliberate choice about what counts as having recorded a finding. `latest.json`
    and its copy in `history/` are the record; Discord is a notification about it, is
    optional, and is allowed to fail. Waiting for delivery would tie the baseline to a
    remote service: a revoked webhook would freeze it indefinitely, and every run after
    that would re-diff against a state ever further in the past, which trades a lost
    message for a monitor that slowly stops describing the host. The cost of this
    choice is real and is written down — a finding whose delivery fails is in the local
    report but never reaches Discord — and belongs to notification design, where the
    archive this commit protects is what a re-send would be built on.

    A write that fails here is caught rather than raised. The report exists, the finding
    is in it, and it deserves to be delivered; the baseline simply stays where it was,
    so the next run recomputes the same diff and says so again. Reporting twice is a
    cost worth paying, and it is the direction this whole function leans: never silence.
    """
    try:
        return commit_baseline(path, plan)
    except Exception:
        return False


def _run(runner: CommandRunner, state_dir: Path, discord_enabled: bool, webhook_url: str | None, discord_timeout: float, delivery_opener: Any) -> dict[str, Any]:
    started = now(); results: dict[str, CollectorResult] = {}
    # Read before anything overwrites it: latest.json still describes the previous run,
    # including whether its message reached Discord. Findings it failed to deliver ride
    # along with this run's, because no later run would mention them again.
    carried = undelivered(read_latest(state_dir))
    collector_functions = (
        ("systemd", collectors.collect_systemd),
        ("systemd_config", collectors.collect_systemd_config),
        ("timers", collectors.collect_timers),
        ("listeners", collectors.collect_listeners),
        ("processes", collectors.collect_processes),
        ("storage", collectors.collect_storage),
        ("zfs", collectors.collect_zfs),
        ("updates", collectors.collect_updates),
        ("accounts", collectors.collect_accounts),
    )
    for name, function in collector_functions:
        try:
            result = function(runner)
        except Exception:
            result = CollectorResult(name, Status.UNKNOWN, error="unexpected_collector_error")
        results[name] = result
    baseline_path = state_dir / "baseline.json"
    plan = prepare_baseline(baseline_path, results)
    # False until the write below succeeds. A reader of latest.json can then tell a run
    # that adopted its own diff from one that computed it and failed to keep it, which
    # is the difference between "you were told once" and "you will be told again".
    baseline = {**plan.outcome, "committed": False}
    findings = evaluate(results, baseline); counts = summary(findings)
    highest = max((key for key, count in counts.items() if count), key=lambda key: SEVERITY_RANK[Severity(key)], default=Severity.OK.value)
    report = {"schema_version": "1.0", "run_id": str(uuid.uuid4()), "started_at": started, "finished_at": now(), "host": {"node": platform.node()[:128], "system": platform.system()}, "collectors": {name: result.to_dict() for name, result in sorted(results.items())}, "baseline": baseline, "findings": [item.to_dict() for item in findings], "summary": counts, "highest_severity": highest, "undelivered": carried, "delivery": {"status": "pending"}}
    write_reports(state_dir, report)
    report["baseline"]["committed"] = _commit(baseline_path, plan)
    kwargs = {"opener": delivery_opener} if delivery_opener is not None else {}
    try:
        report["delivery"] = deliver(report, discord_enabled, webhook_url, discord_timeout, **kwargs)
    except Exception:
        report["delivery"] = {"status": "failed"}
    finally:
        write_reports(state_dir, report)
    return report

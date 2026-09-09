from __future__ import annotations

import json
import os
import re
import stat
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

HISTORY_DIR = "history"
_HISTORY_NAME = re.compile(r"^\d{8}T\d{6}Z-[0-9a-f]{8}-[A-Z]+$")


def secure_directory(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if stat.S_ISLNK(path.lstat().st_mode) or not path.is_dir():
        raise ValueError("state directory must not be a symlink")
    path.chmod(0o700)
    return path.resolve()


def safe_path(root: Path, relative: str) -> Path:
    resolved_root = secure_directory(root)
    if not relative or Path(relative).name != relative:
        raise ValueError("target path escapes state directory")
    candidate = resolved_root / relative
    try:
        if stat.S_ISLNK(candidate.lstat().st_mode):
            raise ValueError("target path must not be a symlink")
    except FileNotFoundError:
        pass
    return candidate


def atomic_write(path: Path, content: str) -> None:
    root = secure_directory(path.parent)
    target = safe_path(root, path.name)
    fd, temporary = tempfile.mkstemp(prefix=f".{target.name}.", dir=root)
    directory_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            fd = -1
            handle.write(content); handle.flush(); os.fsync(handle.fileno())
        try:
            target_stat = os.stat(target.name, dir_fd=directory_fd, follow_symlinks=False)
            if stat.S_ISLNK(target_stat.st_mode):
                raise ValueError("target path must not be a symlink")
        except FileNotFoundError:
            pass
        os.replace(Path(temporary).name, target.name, src_dir_fd=directory_fd, dst_dir_fd=directory_fd)
        os.fsync(directory_fd)
    except BaseException:
        if fd >= 0:
            try: os.close(fd)
            except OSError: pass
        try: os.unlink(temporary)
        except OSError: pass
        raise
    finally:
        os.close(directory_fd)


SEVERITY_ORDER = ("CRITICAL", "HIGH", "WARNING", "UNKNOWN")
EVIDENCE_ORDER = ("account", "group", "uid", "shell", "package", "pockets", "protocol", "port", "bind_scope", "cgroup", "unit", "mountpoint", "pool")
LISTENER_CHANGES = (("new_listeners", "Listeners that appeared"), ("removed_listeners", "Listeners that are gone"), ("bind_changes", "Listeners that changed bind address"))
SERVICE_CHANGES = (("new_services", "Services that appeared"), ("removed_services", "Services that are gone"))


def _local_time(timestamp: str) -> str:
    """The run's clock time where the host stands, not UTC.

    Whoever opens this file is reading it on the machine that wrote it, and a raw
    UTC ISO string makes them do the arithmetic before they can tell whether the
    report is from this morning or last week.
    """
    try:
        return datetime.fromisoformat(timestamp).astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")
    except ValueError:
        return timestamp


def _evidence(finding: dict[str, Any]) -> str:
    """The finding's own facts — the port, the unit, the mountpoint.

    This is the whole reason the file exists: the Discord message deliberately
    carries titles only, so a title without its evidence sends the reader to
    latest.json to find out which listener the alert is even about.

    Known keys lead, in the order one would say them out loud; anything a future
    rule invents follows alphabetically rather than being dropped.
    """
    evidence = finding.get("evidence", {})
    keys = [key for key in EVIDENCE_ORDER if key in evidence] + sorted(key for key in evidence if key not in EVIDENCE_ORDER)
    return " · ".join(f"{key} {evidence[key]}" for key in keys)


def _address(value: str) -> str:
    """Bracket an IPv6 address, or "udp/:::24454" is what the reader gets."""
    return f"[{value}]" if ":" in value else value


def _listener(row: dict[str, Any]) -> str:
    if "from" in row:
        return f"{row['protocol']}/{row['port']}: {', '.join(_address(x) for x in row['from'])} → {', '.join(_address(x) for x in row['to'])}"
    return f"{row['protocol']}/{_address(row['bind_address'])}:{row['port']}"


def render_markdown(report: dict[str, Any]) -> str:
    """A report that opens with what is wrong and never asks the reader to parse JSON."""
    findings, collectors = report["findings"], report["collectors"]
    unavailable = sorted(name for name, result in collectors.items() if result["status"] == "UNKNOWN")
    healthy = f"{len(collectors) - len(unavailable)}/{len(collectors)} OK" + (f", unavailable: {', '.join(unavailable)}" if unavailable else "")
    lines = [
        f"# {report['host']['node']} — {report['highest_severity']}",
        "",
        f"{_local_time(report['finished_at'])} · collectors {healthy} · Discord `{report['delivery']['status']}`",
        "",
        "## Findings",
        "",
    ]
    if not findings:
        lines += ["None. Every rule that could fire on this run stayed silent.", ""]
    for severity in SEVERITY_ORDER:
        matching = [item for item in findings if item["severity"] == severity]
        if not matching:
            continue
        lines += [f"### {severity} — {len(matching)}", ""]
        for finding in matching:
            evidence = _evidence(finding)
            lines.append(f"- **{finding['title']}**" + (f" — {evidence}" if evidence else ""))
            lines.append(f"  {finding['reason']} `{finding['id']}`")
        lines.append("")

    baseline = report["baseline"]
    changes = baseline.get("diff", {})
    lines += ["## Baseline", "", f"Status: `{baseline['status']}`", ""]
    if not any(changes.values()):
        lines += ["No change against the previous run." if changes else "Not compared on this run.", ""]
    for key, heading in LISTENER_CHANGES:
        if changes.get(key):
            lines += [f"{heading}:", ""] + [f"- {_listener(row)}" for row in changes[key]] + [""]
    for key, heading in SERVICE_CHANGES:
        if changes.get(key):
            lines += [f"{heading}:", ""] + [f"- {unit}" for unit in changes[key]] + [""]

    carried = report.get("undelivered") or []
    if carried:
        lines += ["## Never delivered", "", f"{len(carried)} earlier run(s) found something and their message did not reach Discord. This run's message carries it; until one lands, it stays here.", ""]
        for entry in carried:
            when = _local_time(entry.get("finished_at", "")) if entry.get("finished_at") else "unknown time"
            titles = ", ".join(sorted({str(item.get("title")) for item in entry.get("titles", []) if isinstance(item, dict) and item.get("title")}))
            lines.append(f"- {when} — {titles or 'no titles recorded'}")
        lines.append("")

    lines += ["## Collectors", ""]
    for name, result in sorted(collectors.items()):
        lines.append(f"- {name}: **{result['status']}**" + (f" — {result['error']}" if result.get("error") else ""))
    lines += ["", "---", "", f"Run `{report['run_id']}`, started {_local_time(report['started_at'])}. Full data in `latest.json`.", ""]
    return "\n".join(lines)


def _ascii_run(text: str, allowed: str) -> str:
    return "".join(character for character in text if character in allowed)


def history_name(report: dict[str, Any]) -> str:
    """What an archived report is called: when it finished, which run, and how it went.

    UTC and a fixed width so that sorting the names as text sorts them by time. Local
    time would reorder itself at the autumn clock change, where 02:30 CEST comes before
    02:00 CET; a directory that lies about its own order once a year is worse than one
    that never shows local time at all. The run id disambiguates two runs inside one
    second, which the daily timer will never produce and a finer schedule might.

    The severity is in the name so that a future retention pass can decide what to drop
    without opening thousands of files — the whole point, once the monitor runs hourly
    and a year means eight thousand reports. Deriving it from the file content instead
    would mean parsing every one of them, and adding it later would mean renaming an
    archive whose names are otherwise promised never to change.

    Everything is forced into the shape `history_entries()` matches, so a report with a
    surprising run id or severity still lands somewhere that can be found again.
    """
    try:
        finished = datetime.fromisoformat(report["finished_at"]).astimezone(timezone.utc)
    except (KeyError, TypeError, ValueError):
        finished = datetime.now(timezone.utc)
    run_id = _ascii_run(str(report.get("run_id", "")).lower(), "0123456789abcdef")[:8].ljust(8, "0")
    severity = _ascii_run(str(report.get("highest_severity", "")).upper(), "ABCDEFGHIJKLMNOPQRSTUVWXYZ") or "OK"
    return f"{finished.strftime('%Y%m%dT%H%M%SZ')}-{run_id}-{severity}"


def history_entries(state_dir: Path, suffix: str = ".json") -> list[Path]:
    """Every archived report of this kind, oldest first.

    This is the seam retention will use: keeping the newest N is `[:-N]` of this list,
    and dropping only the boring ones is a filter on the severity in the name. Nothing
    here deletes anything today — the monitor reads the host and writes its own
    reports, and unlinking files is not in that description — but the ordering and the
    name check are what a pruner needs, so they are written and tested before there is
    a pruner to get them wrong.

    Only names this module wrote are returned, and symlinks never are. An operator who
    leaves a note in the directory keeps it, and a symlink planted there cannot turn a
    future `unlink()` into a way of deleting something else.
    """
    directory = state_dir / HISTORY_DIR
    if not directory.is_dir():
        return []
    entries = []
    for path in directory.glob(f"*{suffix}"):
        stem = path.name[: -len(suffix)] if suffix else path.name
        if not path.is_symlink() and path.is_file() and _HISTORY_NAME.match(stem):
            entries.append(path)
    return sorted(entries)


UNDELIVERED_LIMIT = 10
# Statuses that end the matter. "disabled" and "not_configured" mean nobody was ever
# waiting for a message, so there is nothing to re-send; every other status means the
# run tried to reach Discord and did not, including "pending" from a run that died
# between writing its report and finishing delivery.
DELIVERED = frozenset({"sent", "disabled", "not_configured"})


def read_latest(state_dir: Path) -> dict[str, Any] | None:
    """The previous run's report, or None when there is nothing readable.

    Must be called before `write_reports()` overwrites it. Every failure is None: a
    missing, corrupt or truncated `latest.json` means this run cannot know what the
    last one delivered, and the honest response is to carry nothing rather than to
    guess or to abort a run that is otherwise fine.
    """
    try:
        with open(safe_path(state_dir, "latest.json"), encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError, UnicodeError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def undelivered(previous: dict[str, Any] | None, limit: int = UNDELIVERED_LIMIT) -> list[dict[str, Any]]:
    """What earlier runs found and never got out, for this run's message to carry.

    A finding about a set is reported on the single run where the set changes, so a
    message that fails to send takes it with it: the baseline has moved on and no later
    run will mention it again. The local report still has it, but the channel is the
    only thing anyone reads, which makes a failed delivery a silent loss of detection —
    the same shape as the baseline-ordering bug, one step further downstream.

    The chain is what makes this work across more than one failure. Each run stores what
    it carried, so a run reading a predecessor that also failed picks up that
    predecessor's backlog along with its own findings, and the whole lot survives until
    one message finally lands. A delivered run returns nothing and the chain resets.

    Runs that found nothing add no entry. Their message carried no finding to lose, and
    an empty entry would only dilute the ones that matter — but their inherited backlog
    is still passed on, which is why the carried list is read before that decision.

    `limit` bounds the chain. A webhook that stays broken for weeks would otherwise grow
    every report without end, and reports are archived. The oldest entries are dropped
    first: when a human finally sees the message, the recent past is the actionable part.
    """
    if not isinstance(previous, dict):
        return []
    delivery = previous.get("delivery")
    status = delivery.get("status") if isinstance(delivery, dict) else None
    if status in DELIVERED:
        return []
    carried = [item for item in previous.get("undelivered", []) if isinstance(item, dict)]
    findings = [item for item in previous.get("findings", []) if isinstance(item, dict)]
    if not findings:
        return carried[-limit:] if limit > 0 else []
    entry = {
        "run_id": previous.get("run_id"),
        "finished_at": previous.get("finished_at"),
        "highest_severity": previous.get("highest_severity"),
        # Titles and severities only, the same two fields the embed is allowed to carry.
        # Storing ids or evidence here would smuggle them into a payload built from this
        # list, which is exactly what the redaction rule exists to prevent.
        "titles": [{"severity": item.get("severity"), "title": item.get("title")} for item in findings],
    }
    return (carried + [entry])[-limit:] if limit > 0 else []


def write_reports(state_dir: Path, report: dict[str, Any]) -> tuple[Path, Path]:
    """Write the run's reports, and keep a dated copy of them that nothing overwrites.

    `latest.json` and `latest.md` keep their paths because the deploy check, the README
    and whoever reads a run all name them. The archive is a second copy rather than a
    rename: a name in `history/` is promised never to change, which is what lets a
    report be referenced months later and what separates this from log rotation.

    Called twice per run, before the Discord delivery and after it. The archived name
    comes from the run id and the finish time, neither of which moves between those two
    calls, so the second write replaces the first and a run leaves exactly one pair of
    files — carrying the delivery outcome, because that write is the later one.
    """
    json_text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    markdown = render_markdown(report)
    json_path, markdown_path = safe_path(state_dir, "latest.json"), safe_path(state_dir, "latest.md")
    atomic_write(json_path, json_text)
    atomic_write(markdown_path, markdown)
    archived = state_dir / HISTORY_DIR / history_name(report)
    atomic_write(archived.with_suffix(".json"), json_text)
    atomic_write(archived.with_suffix(".md"), markdown)
    return json_path, markdown_path

from __future__ import annotations

from collections import Counter
from datetime import datetime
from typing import Any

# Severities rendered as embed fields, most severe first. OK is deliberately absent:
# no rule produces an OK finding, so an "OK" field would always read zero.
REPORTED_SEVERITIES = ("CRITICAL", "HIGH", "WARNING", "UNKNOWN")
SEVERITY_ORDER = {severity: rank for rank, severity in enumerate(REPORTED_SEVERITIES)}
COLORS = {"CRITICAL": 0xB3261E, "HIGH": 0xE8710A, "WARNING": 0xF2B705, "UNKNOWN": 0x8A8D91, "OK": 0x2E9E5B}
MARKS = {"CRITICAL": "\U0001f534", "HIGH": "\U0001f7e0", "WARNING": "\U0001f7e1", "UNKNOWN": "⚪", "OK": "\U0001f7e2"}


FIELD_VALUE_LIMIT = 1024  # Discord rejects an embed field value longer than this.


def _undelivered_field(entries: Any) -> dict[str, Any] | None:
    """Findings from earlier runs whose message never arrived, folded into this one.

    Without this a failed delivery loses a finding for good: it is reported on the one
    run where the set changes, so the next run compares against a baseline that already
    contains it and says nothing. The local report keeps it, but the channel is what
    people read.

    Same redaction rule as everything else here — severity and `title`, nothing else.
    The stored entries deliberately hold no `id`, `reason` or `evidence`, so there is
    nothing here that could leak even by accident.

    The value is truncated rather than dropped when it would exceed Discord's limit: a
    message that says "and six older runs" is worth more than one the API refuses.
    """
    if not isinstance(entries, list) or not entries:
        return None
    lines = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        titles = Counter(
            (item.get("severity"), item.get("title"))
            for item in entry.get("titles", [])
            if isinstance(item, dict) and item.get("title")
        )
        if not titles:
            continue
        when = _relative(entry.get("finished_at"))
        rendered = ", ".join(
            f"{MARKS.get(severity, '⚪')} {title}" + (f" ({count})" if count > 1 else "")
            for (severity, title), count in sorted(titles.items(), key=lambda pair: (SEVERITY_ORDER.get(pair[0][0], 9), pair[0][1] or ""))
        )
        lines.append(f"{when} — {rendered}" if when else rendered)
    if not lines:
        return None
    value, kept = "", 0
    for line in lines:
        candidate = f"{value}\n{line}" if value else line
        if len(candidate) > FIELD_VALUE_LIMIT - 40:
            break
        value, kept = candidate, kept + 1
    if kept < len(lines):
        value = f"{value}\n… and {len(lines) - kept} older run(s)".lstrip("\n")
    return {"name": f"↩ Never delivered — {len(lines)} earlier run(s)", "value": value or "…", "inline": False}


def _worst(entries: Any) -> str | None:
    """The most severe title sitting in the backlog, or None when it is empty."""
    severities = [
        item.get("severity")
        for entry in entries or []
        if isinstance(entry, dict)
        for item in entry.get("titles", [])
        if isinstance(item, dict) and item.get("severity") in SEVERITY_ORDER
    ]
    return min(severities, key=lambda severity: SEVERITY_ORDER[severity]) if severities else None


def _relative(finished_at: Any) -> str:
    """Discord renders <t:…:R> in the reader's own timezone, so no clock maths here."""
    try:
        return f"<t:{int(datetime.fromisoformat(str(finished_at)).timestamp())}:R>"
    except (TypeError, ValueError):
        return ""


def discord_payload(report: dict[str, Any]) -> dict[str, Any]:
    """Render the report as a Discord embed.

    Of each finding only `title` leaves the machine — never `id`, `reason` or
    `evidence` — so no ports, bind addresses, mountpoints or unit names. Titles are
    fixed strings in rules.py; a new rule must not put concrete values in them.
    """
    counts, findings = report["summary"], report["findings"]
    highest, collectors = report["highest_severity"], report["collectors"]
    fields = []
    for severity in REPORTED_SEVERITIES:
        if not counts.get(severity):
            continue
        titles = Counter(item["title"] for item in findings if item["severity"] == severity)
        value = "\n".join(f"{title} ({count})" if count > 1 else title for title, count in sorted(titles.items()))
        fields.append({"name": f"{MARKS[severity]} {severity} — {counts[severity]}", "value": value, "inline": False})
    backlog = _undelivered_field(report.get("undelivered"))
    if backlog:
        fields.append(backlog)
    unavailable = sorted(name for name, result in collectors.items() if result["status"] != "OK")
    health = f"collectors {len(collectors) - len(unavailable)}/{len(collectors)} OK"
    timestamp = int(datetime.fromisoformat(report["finished_at"]).timestamp())
    # A run can be clean and still be carrying a HIGH that an earlier message lost. The
    # colour is the loudest thing in a Discord embed, so it follows the worst severity
    # actually present -- a green card holding two undelivered HIGH findings tells the
    # reader the opposite of the truth. `highest` keeps its meaning, this run's own
    # worst, and the backlog is named separately rather than silently folded into it.
    carried_worst = _worst(report.get("undelivered"))
    shown = max((highest, carried_worst), key=lambda severity: -SEVERITY_ORDER.get(severity, len(REPORTED_SEVERITIES)))
    backlog_note = f" · ↩ earlier: **{carried_worst}**" if carried_worst and carried_worst != highest else ""
    embed = {
        "title": f"Security Monitor — {report['host']['node']}",
        "description": f"highest: **{highest}**{backlog_note} · <t:{timestamp}:R>" + ("" if fields else "\nno findings"),
        "color": COLORS.get(shown, COLORS[highest]),
        "fields": fields,
        "footer": {"text": health + (f" · unavailable: {', '.join(unavailable)}" if unavailable else "")},
    }
    return {"embeds": [embed], "allowed_mentions": {"parse": []}}

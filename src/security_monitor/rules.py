from __future__ import annotations

import ipaddress
from collections import Counter
from typing import Any
from security_monitor.models import SEVERITY_RANK, CollectorResult, Finding, Severity, Status


WILDCARD = {"*", "0.0.0.0", "::"}

# Membership of these is a way to become root, not merely a convenience. `docker` and
# `lxd` hand out a socket that starts containers with the host filesystem mounted;
# `libvirt` can rewrite the disk image of any VM; `sudo` and `wheel` are the front door.
ROOT_EQUIVALENT_GROUPS = {"root", "sudo", "wheel", "docker", "lxd", "libvirt"}
# These read what others did rather than doing it: the journal and the logs in /var/log.
# Worth reporting, not worth the same alarm.
LOG_READING_GROUPS = {"adm", "systemd-journal"}


def bind_severity(address: str) -> Severity:
    if address in WILDCARD:
        return Severity.HIGH
    try:
        return Severity.WARNING if ipaddress.ip_address(address).is_loopback else Severity.HIGH
    except ValueError:
        return Severity.UNKNOWN


def _listener_evidence(item: dict[str, Any]) -> dict[str, Any]:
    """Evidence shared by the arrival and disappearance findings.

    The scope is derived from the address here rather than read from the collector
    row: the baseline stores only the three identity keys, so a listener that came
    out of a diff has no `bind_scope` of its own. All of it stays on the machine —
    `discord_payload()` sends only `title`, never `evidence` — so the scope is for
    the local report, and the address is deliberately not in it even there.
    """
    evidence = {"protocol": item["protocol"], "port": item["port"], "bind_scope": "wildcard" if item["bind_address"] in WILDCARD else "restricted"}
    if item.get("cgroup"):
        evidence["cgroup"] = item["cgroup"]  # whose listener it is, the first thing asked about a new one
    return evidence


def evaluate(results: dict[str, CollectorResult], baseline: dict[str, Any]) -> list[Finding]:
    findings = [Finding(f"collector.{name}.unknown", Severity.UNKNOWN, f"Collector {name} is unavailable", name, "The collector did not provide verified data.") for name, result in sorted(results.items()) if result.status == Status.UNKNOWN]
    if baseline.get("status") == "invalid_integrity":
        findings.append(Finding("baseline.integrity.invalid", Severity.UNKNOWN, "Baseline integrity could not be verified", "baseline", "The existing baseline is corrupt, incompatible, or unsafe and was preserved without overwrite."))
    changes = baseline.get("diff", {})
    for item in changes.get("service_config_changes", []):
        findings.append(Finding(f"service.config_changed.{item['unit']}.{item['property']}", Severity.HIGH, "Service configuration changed", "systemd_config", "An effective service property differs from the previous baseline.", item))
    for key, title in (("new_timers", "New systemd timer observed"), ("removed_timers", "Systemd timer no longer observed")):
        for unit in changes.get(key, []):
            findings.append(Finding(f"timer.{key}.{unit}", Severity.WARNING, title, "timers", "The set of installed or loaded system timers changed.", {"unit": unit}))
    timers = results.get("timers")
    if timers and timers.status == Status.OK:
        for timer in timers.facts.get("timers", []):
            if timer.get("active") == "failed":
                findings.append(Finding(f"timer.failed.{timer['unit']}", Severity.WARNING, "Systemd timer failed", "timers", "The timer is in the failed state.", {"unit": timer["unit"], "sub": timer.get("sub")}))
    for item in changes.get("new_listeners", []):
        findings.append(Finding(f"listener.new.{item['protocol']}.{item['port']}.{item['bind_address']}", bind_severity(item["bind_address"]), "New listener observed", "listeners", "A normalized listener is absent from the previous baseline.", _listener_evidence(item)))
    for item in changes.get("removed_listeners", []):
        findings.append(Finding(f"listener.removed.{item['protocol']}.{item['port']}.{item['bind_address']}", Severity.WARNING, "Listener no longer observed", "listeners", "A listener from the previous baseline is gone.", _listener_evidence(item)))
    for item in changes.get("bind_changes", []):
        severity = max((bind_severity(x) for x in item["to"]), key=lambda x: SEVERITY_RANK[x], default=Severity.UNKNOWN)
        evidence = {key: item[key] for key in ("protocol", "port", "from", "to", "cgroup", "from_cgroups", "to_cgroups") if key in item}
        evidence["to_wildcard"] = any(x in WILDCARD for x in item["to"])
        findings.append(Finding(f"listener.bind_changed.{item['protocol']}.{item['port']}", severity, "Listener bind address changed", "listeners", "The bind address set differs from the previous baseline.", evidence))
    for unit in changes.get("new_services", []):
        findings.append(Finding(f"service.new.{unit}", Severity.WARNING, "New service observed", "systemd", "The service is absent from the previous baseline.", {"unit": unit}))
    for unit in changes.get("removed_services", []):
        findings.append(Finding(f"service.removed.{unit}", Severity.WARNING, "Service no longer observed", "systemd", "The service existed in the previous baseline.", {"unit": unit}))
    for name in changes.get("removed_pools", []):
        # HIGH rather than the WARNING every other disappearance gets, and not the
        # CRITICAL a broken pool gets. A pool that is gone cannot be asked about its
        # health at all: the run that would have said CRITICAL for a degraded pool now
        # says nothing about it, so this marks the loss of visibility without claiming
        # to know the data is lost. A deliberate export looks the same from here, which
        # is why it is not CRITICAL.
        findings.append(Finding(f"zfs.pool.removed.{name}", Severity.HIGH, "ZFS pool no longer observed", "zfs", "A pool from the previous baseline is absent from this run.", {"pool": name}))
    for name in changes.get("new_pools", []):
        findings.append(Finding(f"zfs.pool.new.{name}", Severity.WARNING, "New ZFS pool observed", "zfs", "A pool is absent from the previous baseline.", {"pool": name}))
    for item in changes.get("new_accounts", []):
        findings.append(Finding(f"account.new.{item['name']}", Severity.WARNING, "New account observed", "accounts", "The account is absent from the previous baseline.", {"account": item["name"], "uid": item["uid"], "shell": item["shell"]}))
    for item in changes.get("removed_accounts", []):
        findings.append(Finding(f"account.removed.{item['name']}", Severity.WARNING, "Account no longer observed", "accounts", "The account existed in the previous baseline.", {"account": item["name"], "uid": item["uid"]}))
    for item in changes.get("account_changes", []):
        field = item["field"]
        severity = Severity.HIGH if field == "uid" else Severity.WARNING
        title = "Account UID changed" if field == "uid" else "Account login shell changed"
        findings.append(Finding(f"account.{field}_changed.{item['name']}", severity, title, "accounts", "An existing account attribute differs from the previous baseline.", {"account": item["name"], "field": field, "from": item["from"], "to": item["to"]}))
    for item in changes.get("group_changes", []):
        # Only groups whose membership is a privilege produce findings. Every group's
        # membership is in the baseline, so widening the policy later needs no reset of
        # the file on the host — and a change in `users` or `plugdev` stays out of the
        # channel, where it would be noise standing next to a new member of `docker`.
        group = item["group"]
        severity = Severity.HIGH if group in ROOT_EQUIVALENT_GROUPS else Severity.WARNING if group in LOG_READING_GROUPS else None
        if severity is None:
            continue
        for account in item["added"]:
            findings.append(Finding(f"account.group_added.{group}.{account}", severity, "Account added to a privileged group", "accounts", "The account is a member of a privileged group it was not in before.", {"account": account, "group": group}))
        for account in item["removed"]:
            findings.append(Finding(f"account.group_removed.{group}.{account}", Severity.WARNING, "Account removed from a privileged group", "accounts", "The account left a privileged group it was in before.", {"account": account, "group": group}))
    accounts = results.get("accounts")
    if accounts and accounts.status == Status.OK:
        # State, not a set: recomputed every run, so it keeps saying so until it is not
        # true any more. A second uid 0 is the textbook back door and needs no baseline
        # to be wrong — it is wrong on a host the monitor has never seen before.
        for account in accounts.facts.get("accounts", []):
            if account.get("uid") == 0 and account.get("name") != "root":
                findings.append(Finding(f"account.uid_zero.{account['name']}", Severity.CRITICAL, "Account other than root has uid 0", "accounts", "The account has superuser rights by uid, not by group.", {"account": account["name"], "shell": account.get("shell", "unknown")}))
    systemd = results.get("systemd")
    if systemd and systemd.status == Status.OK:
        # A unit that failed is state, not a set: unlike the baseline diff above, this is
        # recomputed from scratch every run, so it keeps reporting for as long as the unit
        # stays failed. That is the same bargain as filesystem capacity and ZFS health,
        # and the right one — a failure nobody has fixed is still true tomorrow.
        #
        # `load=not-found` is emphatically not a failure. Those are units something still
        # references after the package that provided them was removed. Reporting these
        # as failures would hide actual failures among stale references.
        #
        # The unit name stays out of `title` and lives in `evidence`, because `title` is
        # the only field that leaves the machine for Discord.
        for service in systemd.facts.get("services", []):
            if service.get("active") == "failed":
                findings.append(Finding(f"service.failed.{service['unit']}", Severity.WARNING, "Systemd unit failed", "systemd", "The unit is in the failed state.", {"unit": service["unit"], "sub": service.get("sub", "unknown")}))
    updates = results.get("updates")
    if updates and updates.status == Status.OK:
        # One finding for all waiting packages: the job is one
        # `apt upgrade` however many packages it covers, so it is one WARNING.
        # The number goes in the title because the title is all Discord gets. It is a bare
        # count, never a package name; names stay in `evidence`. The id does not change
        # when another package joins, so a future notify-on-change must compare
        # `evidence["packages"]` rather than the set of ids.
        packages = updates.facts.get("security_packages", [])
        if packages:
            # The collector caps the list at 200; the count is the real total.
            count = updates.facts.get("security_count", len(packages))
            title = "Security update available" + (f" ({count})" if count > 1 else "")
            findings.append(Finding("updates.security", Severity.WARNING, title, "updates", "Packages can be upgraded from a security pocket.", {"count": count, "packages": ", ".join(package["name"] for package in packages)}))
        # State, like a full disk: true again tomorrow until somebody reboots. None means
        # the question could not be asked, and is left to the collector to explain.
        if updates.facts.get("reboot_required") is True:
            findings.append(Finding("updates.reboot_required", Severity.WARNING, "Reboot required", "updates", "The package tooling left the reboot-required marker in /run.", {}))
    storage = results.get("storage")
    if storage and storage.status == Status.OK:
        for fs in storage.facts.get("filesystems", []):
            percent = fs.get("used_percent")
            severity = Severity.CRITICAL if isinstance(percent, int) and percent >= 95 else Severity.WARNING if isinstance(percent, int) and percent >= 85 else None
            if severity:
                findings.append(Finding(f"storage.capacity.{fs['mountpoint']}", severity, "Filesystem capacity high", "storage", "Usage crossed a documented threshold.", {"mountpoint": fs["mountpoint"], "used_percent": percent}))
    zfs = results.get("zfs")
    if zfs and zfs.status == Status.OK:
        for pool in zfs.facts.get("pools", []):
            if pool.get("health") != "ONLINE":
                findings.append(Finding(f"zfs.health.{pool['name']}", Severity.CRITICAL, "ZFS pool health is not ONLINE", "zfs", "zpool returned a verified non-ONLINE state.", {"pool": pool["name"], "health": pool["health"]}))
            elif pool.get("capacity_percent", 0) >= 90:
                findings.append(Finding(f"zfs.capacity.{pool['name']}", Severity.HIGH, "ZFS pool capacity high", "zfs", "Pool capacity is at least 90 percent.", {"pool": pool["name"], "capacity_percent": pool["capacity_percent"]}))
    return findings


def summary(findings: list[Finding]) -> dict[str, int]:
    counts = Counter(item.severity.value for item in findings)
    return {severity.value: counts.get(severity.value, 0) for severity in Severity}

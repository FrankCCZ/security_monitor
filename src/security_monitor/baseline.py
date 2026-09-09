from __future__ import annotations

import ipaddress
import json
import os
import stat
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any
from security_monitor.models import CollectorResult, Status
from security_monitor.reporting import atomic_write

SCHEMA = "2"
READABLE_SCHEMAS = {"1", "2"}
EPHEMERAL_RANGE_PATH = "/proc/sys/net/ipv4/ip_local_port_range"


def ephemeral_range(path: str = EPHEMERAL_RANGE_PATH) -> tuple[int, int] | None:
    """The port range the kernel hands out to programs that ask for port 0.

    Returns None when the range cannot be read or is nonsensical. None means
    "suppress nothing": hiding a listener has to rest on positive knowledge, so an
    unreadable procfs degrades to the old, noisier behaviour rather than to silence.
    """
    try:
        with open(path, encoding="utf-8") as handle:
            low, high = (int(value) for value in handle.read().split()[:2])
    except (OSError, UnicodeError, ValueError):
        return None
    return (low, high) if 0 < low <= high <= 65535 else None


def _key(row: dict[str, Any]) -> tuple[str, int, str]:
    return (row["protocol"], row["port"], row["bind_address"])


def _identity(row: dict[str, Any], ephemeral: bool) -> str:
    """What makes this listener the same listener as the one seen last time.

    Usually the port: it is chosen by whoever wrote the unit file and survives every
    restart. For a port out of the kernel's ephemeral range it is the opposite — the
    number is drawn anew on each restart and identifies nothing — so the cgroup owning
    the socket takes its place and the port becomes a mere attribute. `*` marks that
    substitution, so the two kinds of identity can never collide.

    Without a cgroup there is nothing to fall back on but the port, which is what
    schema 1 always did. A stored row that predates identities is read the same way,
    so an existing baseline keeps working instead of being discarded.
    """
    if ephemeral and row.get("cgroup"):
        return f"{row['protocol']}:*:{row['bind_address']}:{row['cgroup']}"
    return f"{row['protocol']}:{row['port']}:{row['bind_address']}"


def _stored_identity(row: dict[str, Any]) -> str:
    return row.get("identity") or _identity(row, ephemeral=False)


def _loopback(address: str) -> bool:
    try:
        return ipaddress.ip_address(address).is_loopback
    except ValueError:
        return False


class BaselineState(StrEnum):
    MISSING = "missing"
    VALID = "valid"
    INVALID = "invalid"


@dataclass(frozen=True)
class BaselineLoad:
    state: BaselineState
    data: dict[str, Any] | None = None


@dataclass(frozen=True)
class BaselinePlan:
    """What a run decided about the baseline, before any of it is on disk.

    `outcome` is the part that goes into the report — the status and the diff a reader
    sees. `candidate` is the file that would replace the baseline, and it is None for
    every run that must not replace it, so "decided not to write" and "wrote nothing
    by accident" cannot be confused at the call site.
    """

    outcome: dict[str, Any]
    candidate: dict[str, Any] | None = None


def snapshot(results: dict[str, CollectorResult], ephemeral: tuple[int, int] | None = None, previous: dict[str, Any] | None = None) -> dict[str, Any]:
    """Split observed listeners into tracked ones and ones still on probation.

    A port inside the kernel's ephemeral range was handed out at random, so a single
    sighting says nothing: after a restart the same program appears under a different
    number, which can only ever look like a brand new listener. What distinguishes a
    service from noise is persistence, not the port number — filtering by number alone
    would drop WireGuard on udp/51820, which sits inside the range on a stock Linux.

    When the socket carries a cgroup, that question is settled without waiting: the
    unit behind it is the identity, the port is an attribute, and a restart changes
    nothing. Such a listener is tracked on first sight and reported at once — the
    delay was the price of a bad identity, never a safety margin.

    Only a socket with no cgroup still has to serve probation, for example a kernel
    socket without an owning process. It enters the tracked baseline
    once it has been seen twice in a row, or if it was already tracked; until then it
    waits in `pending_listeners` and produces no findings.

    A random port bound to loopback is dropped outright, not put on probation: it is
    unreachable from outside, so it poses no exposure question, while a long-running
    local service picks a new number on every restart and would otherwise churn out a
    disappearance and an arrival forever. A loopback listener on a fixed port stays
    tracked as before — the pair of properties is what makes it meaningless.

    The founding run — `previous is None`, no baseline on disk yet, as opposed to a
    `{}` baseline that exists and knows nothing — counts everything it observes as
    seen before. What runs when the baseline is founded is the status quo, not an
    arrival; probating it would let the next run promote it and report an untouched
    host's own WireGuard as a new wildcard listener. The loopback rule is policy
    rather than probation and drops on the founding run too.
    """
    low, high = ephemeral or (0, -1)  # an unreadable range matches no port, so nothing waits
    rows = []
    for source in results["listeners"].facts.get("listeners", []):
        row = {key: source[key] for key in ("protocol", "port", "bind_address")}
        random_port = low <= row["port"] <= high
        if source.get("cgroup"):
            # Kept for every listener, not only where it is the identity: a finding
            # about a listener that just vanished can name the unit it belonged to
            # only if the baseline remembered it.
            row["cgroup"] = source["cgroup"]
        row["identity"] = _identity(row, random_port)
        rows.append((row, random_port))
    seen_before = {row["identity"] for row, _ in rows} if previous is None else {_stored_identity(row) for key in ("listeners", "pending_listeners") for row in previous.get(key, [])}
    tracked, pending = [], []
    for row, random_port in rows:
        if not random_port:
            tracked.append(row)
        elif _loopback(row["bind_address"]):
            continue  # policy, and it outranks having an identity: still no exposure
        elif "cgroup" in row:
            tracked.append(row)
        elif row["identity"] in seen_before:
            tracked.append(row)
        else:
            pending.append(row)
    return {"schema_version": SCHEMA, "listeners": tracked, "services": [row["unit"] for row in results["systemd"].facts.get("services", [])], "pending_listeners": pending, **_pools_section(results, previous), **_accounts_section(results, previous), **_systemd_sections(results, previous)}


def _systemd_sections(results, previous):
    sections = {}
    for name in ("systemd_config", "timers"):
        result = results.get(name)
        if result is not None and result.status == Status.OK:
            sections[name] = result.facts["units"] if name == "systemd_config" else sorted(row["unit"] for row in result.facts["timers"])
        elif previous and name in previous:
            sections[name] = previous[name]
    return sections


def _pools_section(results: dict[str, CollectorResult], previous: dict[str, Any] | None) -> dict[str, Any]:
    """The pools this host has, or the previous answer when there is no new one.

    Health and capacity are read fresh every run and belong to the rules; only the
    **names** are stored, because the question this section answers is whether a pool
    stopped existing. That was invisible before: `zpool` answering with nothing parses
    as valid with an empty list, no rule fires on an empty list, and nothing else
    remembered that there had been three pools a moment earlier. A pool that was
    exported, failed or simply could not be reached read as a clean run — the same shape
    as the netlink bug, a degraded answer indistinguishable from a healthy one.

    Carried forward when the collector is not OK, for the reason `_accounts_section()`
    spells out: an unavailable collector is reported on its own and must not also rewrite
    history into "there were never any pools". Absence and emptiness stay apart too, so a
    baseline written before this existed says "no information" rather than "no pools",
    and a host that genuinely has none stays quiet instead of announcing a loss.
    """
    result = results.get("zfs")
    if result is None or result.status != Status.OK:
        return {"pools": previous["pools"]} if previous and "pools" in previous else {}
    return {"pools": sorted(str(pool["name"]) for pool in result.facts.get("pools", []) if "name" in pool)}


def _accounts_section(results: dict[str, CollectorResult], previous: dict[str, Any] | None) -> dict[str, Any]:
    """Accounts and group membership, or the previous answer when there is no new one.

    Carrying the old section forward rather than dropping it is the whole point: a
    baseline written without accounts would silently forget every account it knew, and
    the run after it would announce all existing accounts as new. An unavailable collector is
    already reported on its own; it must not also rewrite history.

    Absence and emptiness are kept apart deliberately. A baseline with no `accounts`
    key at all is one written before this existed, and `diff()` reads that as "no
    information" rather than "no accounts" — otherwise the first run of this version
    would report every account on the host as an arrival.

    Group membership is stored for **every** group, not only the interesting ones. Which
    group counts as privileged is a policy, it lives in the rules, and keeping it out of
    the baseline means the list can grow later without resetting the file on the host.
    """
    result = results.get("accounts")
    if result is None or result.status != Status.OK:
        return {key: previous[key] for key in ("accounts", "groups") if previous and key in previous}
    accounts = [{key: row[key] for key in ("name", "uid", "shell")} for row in result.facts.get("accounts", [])]
    return {"accounts": accounts, "groups": {row["name"]: list(row["members"]) for row in result.facts.get("groups", [])}}


def _valid_accounts(value: Any) -> bool:
    return isinstance(value, list) and all(
        isinstance(item, dict) and isinstance(item.get("name"), str) and isinstance(item.get("uid"), int) and isinstance(item.get("shell"), str)
        for item in value
    )


def _valid_groups(value: Any) -> bool:
    return isinstance(value, dict) and all(
        isinstance(name, str) and isinstance(members, list) and all(isinstance(member, str) for member in members)
        for name, members in value.items()
    )


def _valid_listeners(value: Any) -> bool:
    return isinstance(value, list) and all(
        isinstance(item, dict)
        and isinstance(item.get("protocol"), str)
        and isinstance(item.get("port"), int)
        and isinstance(item.get("bind_address"), str)
        and isinstance(item.get("identity", ""), str)
        and isinstance(item.get("cgroup", ""), str)
        for item in value
    )


def _valid(data: Any) -> bool:
    # Schema 1 is still readable: its rows have no identity, and _stored_identity()
    # gives them the port-based one they were written with, so an existing baseline
    # is upgraded in place on the next run instead of being thrown away as corrupt.
    if not isinstance(data, dict) or not isinstance(data.get("schema_version"), str) or data["schema_version"] not in READABLE_SCHEMAS:
        return False
    services = data.get("services")
    configs = data.get("systemd_config", {})
    if not isinstance(configs, dict) or not all(
        isinstance(name, str) and isinstance(properties, dict)
        and set(properties) == {"User", "Group", "SupplementaryGroups", "ExecStart"}
        and all(isinstance(value, str) for value in properties.values())
        for name, properties in configs.items()
    ):
        return False
    timers = data.get("timers", [])
    if not isinstance(timers, list) or not all(isinstance(name, str) for name in timers):
        return False
    if not isinstance(services, list) or not all(isinstance(unit, str) for unit in services):
        return False
    # pending_listeners, accounts and groups were all added later; a baseline written
    # before any of them is still valid, and their absence is what tells diff() that
    # this host has no account history yet rather than no accounts.
    if not _valid_accounts(data.get("accounts", [])) or not _valid_groups(data.get("groups", {})):
        return False
    pools = data.get("pools", [])
    if not isinstance(pools, list) or not all(isinstance(name, str) for name in pools):
        return False
    return _valid_listeners(data.get("listeners")) and _valid_listeners(data.get("pending_listeners", []))


def load(path: Path) -> BaselineLoad:
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        return BaselineLoad(BaselineState.MISSING)
    except OSError:
        return BaselineLoad(BaselineState.INVALID)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return BaselineLoad(BaselineState.INVALID)
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            fd = -1
            data = json.load(handle)
        return BaselineLoad(BaselineState.VALID, data) if _valid(data) else BaselineLoad(BaselineState.INVALID)
    except (OSError, json.JSONDecodeError, UnicodeError):
        return BaselineLoad(BaselineState.INVALID)
    finally:
        if fd >= 0:
            os.close(fd)


def _rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The listener as a finding should describe it: what it is, and whose it is.

    `identity` stays behind — it is bookkeeping, and for an ephemeral port it repeats
    the cgroup anyway.
    """
    return [{key: row[key] for key in ("protocol", "port", "bind_address", "cgroup") if key in row} for row in sorted(rows, key=_key)]


def _by_identity(rows: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    """The sockets sharing one identity, deduplicated by protocol, port and address.

    A cgroup identity can cover more than one socket: nothing stops a unit from holding
    several kernel-assigned ports, and then the identity says whose they are but not how
    many. Indexing rows by identity in a plain dict kept one of them and dropped the
    rest, so a service going from one random port to two — or back — produced no finding
    at all. The baseline on disk had both rows all along; only the comparison lost them.

    Deduplication is what keeps a port-based identity to a single socket, since there the
    key and the identity are the same three fields. SO_REUSEPORT lets several sockets
    share a fixed port, and there the count means nothing: the port is either exposed or
    it is not, and reporting a removal because two workers became one would be false.
    """
    grouped: dict[str, dict[tuple[str, int, str], dict[str, Any]]] = {}
    for row in rows:
        grouped.setdefault(_stored_identity(row), {})[_key(row)] = row
    return {identity: sorted(members.values(), key=_key) for identity, members in grouped.items()}


def _surplus(rows: list[dict[str, Any]], against: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The sockets of one identity that the other side has no counterpart for.

    Called both ways round: what `new` holds beyond `old` has arrived, what `old` holds
    beyond `new` is gone. An identity present on one side only falls out of the same
    arithmetic, which is why an ordinary listener needs no separate case.

    Equal counts report nothing — that is the renumbering this identity exists to
    suppress, whether one socket changed number or all of them did. When the counts
    differ, the sockets named are the ones the other side does not have, lowest port
    first, so a socket that stayed put is never reported as new. Which of several
    renumbered ports is "the" arrival is not a question with an answer: the count grew,
    and the port was chosen by the kernel. Naming one that is genuinely there and
    genuinely was not before is the closest true statement available.
    """
    extra = len(rows) - len(against)
    if extra <= 0:
        return []
    counterpart = {_key(row) for row in against}
    return [row for row in rows if _key(row) not in counterpart][:extra]


def _listeners_by_port(rows: list[dict[str, Any]]) -> dict[tuple[str, int], list[dict[str, Any]]]:
    grouped: dict[tuple[str, int], list[dict[str, Any]]] = {}
    for row in rows:
        grouped.setdefault((row["protocol"], row["port"]), []).append(row)
    return grouped


def _pool_changes(old: dict[str, Any], new: dict[str, Any]) -> dict[str, list[Any]]:
    """Which pools arrived and which stopped existing.

    Nothing at all when either side lacks the section, the same guard the accounts
    changes use: a baseline written before pools were stored knows nothing about them,
    which is not the same as knowing there were none. Without it the first run of this
    version would announce every pool on the host as an arrival, and a run whose zfs
    collector was unavailable would announce them all as gone — the exact false alarm
    this whole section exists to make impossible.
    """
    was, now = old.get("pools"), new.get("pools")
    if was is None or now is None:
        return {}
    return {"new_pools": sorted(set(now) - set(was)), "removed_pools": sorted(set(was) - set(now))}


def _account_changes(old: dict[str, Any], new: dict[str, Any]) -> dict[str, list[Any]]:
    """Who appeared, who left, and which attributes or group memberships changed.

    Returns nothing at all when either side lacks the section. A baseline written
    before accounts existed knows nothing about them, which is not the same as knowing
    there were none — reading absence as an empty set would make the first run of this
    version announce all existing accounts as new arrivals. The same guard
    covers a run whose accounts collector was unavailable.

    Membership is compared for every group the baseline holds. Whether a change matters,
    and how loudly, is decided by the rules; this only reports that it happened.
    """
    old_accounts, new_accounts = old.get("accounts"), new.get("accounts")
    if old_accounts is None or new_accounts is None:
        return {}
    was = {row["name"]: row for row in old_accounts}
    now = {row["name"]: row for row in new_accounts}
    old_groups, new_groups = old.get("groups") or {}, new.get("groups") or {}
    changes = []
    for group in sorted(old_groups.keys() | new_groups.keys()):
        before, after = set(old_groups.get(group, [])), set(new_groups.get(group, []))
        if before != after:
            changes.append({"group": group, "added": sorted(after - before), "removed": sorted(before - after)})
    return {
        "new_accounts": [now[name] for name in sorted(now.keys() - was.keys())],
        "removed_accounts": [was[name] for name in sorted(was.keys() - now.keys())],
        "account_changes": [
            {"name": name, "field": field, "from": was[name][field], "to": now[name][field]}
            for name in sorted(was.keys() & now.keys())
            for field in ("uid", "shell")
            if was[name][field] != now[name][field]
        ],
        "group_changes": changes,
    }


def _systemd_changes(old, new):
    changes = {}
    if "timers" in old and "timers" in new:
        changes["new_timers"] = sorted(set(new["timers"]) - set(old["timers"]))
        changes["removed_timers"] = sorted(set(old["timers"]) - set(new["timers"]))
    if "systemd_config" in old and "systemd_config" in new:
        before, after = old["systemd_config"], new["systemd_config"]
        changes["service_config_changes"] = [
            {"unit": unit, "property": key, "from": before[unit][key], "to": after[unit][key]}
            for unit in sorted(before.keys() & after.keys())
            for key in sorted(before[unit])
            if before[unit][key] != after[unit][key]
        ]
    return changes


def diff(old: dict[str, Any], new: dict[str, Any]) -> dict[str, list[Any]]:
    # Arrivals and disappearances go by identity, which for a kernel-assigned port is
    # the owning cgroup rather than the number. Bind address sets are also compared
    # per port, but only a port-based identity can merge an arrival/removal pair.
    #
    # An identity is compared as the set of sockets under it, not as a single row: one
    # cgroup can own several sockets, and how many there are is the part a renumbering
    # must not be allowed to hide.
    old_by_identity = _by_identity(old.get("listeners", []))
    new_by_identity = _by_identity(new.get("listeners", []))
    arrived, gone = [], []
    for identity in old_by_identity.keys() | new_by_identity.keys():
        was, now = old_by_identity.get(identity, []), new_by_identity.get(identity, [])
        arrived += _surplus(now, was)
        gone += _surplus(was, now)
    old_s, new_s = set(old.get("services", [])), set(new.get("services", []))
    old_map = _listeners_by_port(old.get("listeners", []))
    new_map = _listeners_by_port(new.get("listeners", []))
    bind_changes = []
    merged_before, merged_after = set(), set()
    for protocol, port in sorted(old_map.keys() & new_map.keys()):
        before, after = old_map[(protocol, port)], new_map[(protocol, port)]
        was = sorted({row["bind_address"] for row in before})
        now = sorted({row["bind_address"] for row in after})
        if was == now:
            continue
        old_owners = {row.get("cgroup") or "" for row in before}
        new_owners = {row.get("cgroup") or "" for row in after}
        change = {"protocol": protocol, "port": port, "from": was, "to": now,
                  "from_cgroups": sorted(old_owners - {""}), "to_cgroups": sorted(new_owners - {""})}
        same_owner = old_owners == new_owners and len(old_owners) == 1 and "" not in old_owners
        if same_owner:
            change["cgroup"] = next(iter(old_owners))
        bind_changes.append(change)
        # Only a single-address move with positive owner knowledge replaces the
        # arrival/removal pair. Keep multi-address changes and ambiguous owners
        # explicit. A kernel-assigned port is an attribute, never proof of a move.
        if (len(was) == len(now) == 1 and same_owner
                and all(_stored_identity(row) == _identity(row, ephemeral=False) for row in before + after)):
            merged_before.update(_key(row) for row in before)
            merged_after.update(_key(row) for row in after)
    return {
        "new_listeners": _rows([row for row in arrived if _key(row) not in merged_after]),
        "removed_listeners": _rows([row for row in gone if _key(row) not in merged_before]),
        "new_services": sorted(new_s - old_s),
        "removed_services": sorted(old_s - new_s),
        "bind_changes": bind_changes,
        **_pool_changes(old, new),
        **_account_changes(old, new),
        **_systemd_changes(old, new),
    }


def prepare(path: Path, results: dict[str, CollectorResult]) -> BaselinePlan:
    """Work out what changed and what the new baseline would be, writing nothing.

    Reading the baseline and replacing it used to be one step, which put the write
    before the report that describes it. That ordering decides what happens when the
    report cannot be written: the baseline had already moved on, so the diff it
    contained was gone, and the next run compared against a state nobody had ever
    been told about. A new wildcard listener was reported exactly once, into a report
    that failed to reach the disk, and never again — the monitor stayed quiet because
    it believed it had already said its piece.

    Splitting the decision from the write lets the caller put the durable local record
    in between. Nothing here touches the filesystem except to read: `load()` opens the
    baseline read-only and `snapshot()` is a pure function of the collector results, so
    a plan can be computed and then thrown away without leaving a trace.
    """
    complete = all(results[name].status == Status.OK for name in ("listeners", "systemd"))
    loaded = load(path)
    # Reported so the effective range is observable in latest.json — the unit runs
    # under ProtectKernelTunables=, and a silently unreadable procfs would otherwise
    # only show up as the return of the noise it is meant to suppress.
    ephemeral = ephemeral_range()
    reported = {"ephemeral_port_range": list(ephemeral) if ephemeral else None}
    if loaded.state == BaselineState.INVALID:
        return BaselinePlan({"status": "invalid_integrity", "initialized": False, "diff": {}, **reported})
    if not complete:
        return BaselinePlan({"status": "not_updated_partial_failure", "initialized": loaded.state == BaselineState.VALID, "diff": {}, **reported})
    current = snapshot(results, ephemeral, loaded.data)
    if loaded.state == BaselineState.MISSING:
        return BaselinePlan({"status": "initialized", "initialized": True, "diff": {}, **reported}, current)
    assert loaded.data is not None
    changes = diff(loaded.data, current)
    return BaselinePlan({"status": "updated", "initialized": True, "diff": changes, **reported}, current)


def commit(path: Path, plan: BaselinePlan) -> bool:
    """Adopt the prepared baseline, and say whether anything was adopted.

    Returns False for the runs that deliberately keep the old file — a corrupt
    baseline, or a run whose listeners or systemd came back unusable. Those are not
    failures to write; they are decisions not to, taken in `prepare()`, and the plan
    carries no candidate precisely so that this function cannot be talked into
    overwriting a baseline that the run was not qualified to replace.
    """
    if plan.candidate is None:
        return False
    atomic_write(path, json.dumps(plan.candidate, indent=2, sort_keys=True) + "\n")
    return True

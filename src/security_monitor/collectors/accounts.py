"""Who exists on this host, and who is in which group.

Two commands rather than one, because the answer to "who is in `docker`" is not in
either file alone. `/etc/group` lists supplementary members; a user whose *primary*
group is `docker` appears nowhere in that list and is a member all the same. Reading
only the group file would therefore miss the quietest way of handing out a privilege,
which is exactly the way worth catching. The collector reports the union and calls it
`members`, the same way the listener collector reports a canonical address rather than
whichever spelling `ss` happened to use.

`getent` rather than reading `/etc/passwd` directly: it asks NSS, so accounts that
come from somewhere other than the flat files are still seen, and it needs no root.
"""
from security_monitor.collectors.common import ParsedOutput
from security_monitor.models import CollectorResult, Status
from security_monitor.runner import CommandRunner

PASSWD_COMMAND = ("getent", "passwd")
GROUP_COMMAND = ("getent", "group")


def _accounts(text: str) -> list[dict[str, object]] | None:
    accounts = []
    for line in text.splitlines():
        if not line.strip():
            continue
        parts = line.split(":")
        if len(parts) != 7:
            return None
        try:
            uid, gid = int(parts[2]), int(parts[3])
        except ValueError:
            return None
        accounts.append({"name": parts[0], "uid": uid, "gid": gid, "shell": parts[6]})
    return accounts


def _groups(text: str) -> list[dict[str, object]] | None:
    groups = []
    for line in text.splitlines():
        if not line.strip():
            continue
        parts = line.split(":")
        if len(parts) != 4:
            return None
        try:
            gid = int(parts[2])
        except ValueError:
            return None
        groups.append({"name": parts[0], "gid": gid, "members": [member for member in parts[3].split(",") if member]})
    return groups


def parse(passwd_text: str, group_text: str) -> ParsedOutput:
    """Accounts, and groups whose membership already includes the primary-group users.

    Neither answer may be empty. A host with no accounts and no groups does not exist,
    so an empty answer means the question did not reach NSS — reporting it as a clean
    baseline would quietly retire every account the monitor knew about.
    """
    accounts, groups = _accounts(passwd_text), _groups(group_text)
    if accounts is None or groups is None or not accounts or not groups:
        return ParsedOutput.invalid()
    primary: dict[int, list[str]] = {}
    for account in accounts:
        primary.setdefault(int(account["gid"]), []).append(str(account["name"]))
    # NSS can answer with more than one line for the same group. Keeping one line
    # per name would keep whichever arrived last and drop the other's members.
    # Union all membership lists instead;
    # for a privilege question, counting someone in twice is the harmless direction.
    merged: dict[str, dict[str, object]] = {}
    for group in groups:
        name = str(group["name"])
        members = set(group["members"]) | set(primary.get(int(group["gid"]), []))
        if name in merged:
            merged[name]["members"] = sorted(set(merged[name]["members"]) | members)
            merged[name]["gid"] = min(int(merged[name]["gid"]), int(group["gid"]))
        else:
            merged[name] = {"name": name, "gid": int(group["gid"]), "members": sorted(members)}
    return ParsedOutput({"accounts": sorted(accounts, key=lambda row: str(row["name"])), "groups": [merged[name] for name in sorted(merged)]})


def collect(runner: CommandRunner) -> CollectorResult:
    """Both commands or nothing: half the answer is not a smaller answer, it is a wrong one."""
    try:
        passwd, group = runner.run(PASSWD_COMMAND), runner.run(GROUP_COMMAND)
        for result in (passwd, group):
            if not result.ok:
                return CollectorResult("accounts", Status.UNKNOWN, error=result.error or "command_failed")
        parsed = parse(passwd.stdout, group.stdout)
        if not parsed.valid:
            return CollectorResult("accounts", Status.UNKNOWN, error=parsed.error or "invalid_output")
        return CollectorResult("accounts", Status.OK, parsed.facts)
    except (OSError, PermissionError, ValueError, IndexError):
        return CollectorResult("accounts", Status.UNKNOWN, error="collector_error")

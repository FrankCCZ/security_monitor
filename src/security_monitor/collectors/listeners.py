import ipaddress
from security_monitor.collectors.common import ParsedOutput, command_collector
from security_monitor.runner import CommandRunner

COMMAND = ("ss", "-H", "-lntu", "-e")


def _endpoint(value: str) -> tuple[str, int]:
    if value.startswith("[") and "]:" in value:
        address, port = value[1:].rsplit("]:", 1)
    else:
        address, port = value.rsplit(":", 1)
    return address, int(port)


def _canonical(address: str) -> str:
    """Canonicalize an ss bind address so equivalent sockets compare equal.

    ss renders the same socket differently depending on the data source it can
    reach: the IPv6 wildcard appears as either "*" (dual-stack) or "::", and an
    interface-bound address may carry a "%iface" scope suffix. Storing either
    rendering verbatim makes the baseline diff report bind changes for sockets
    that never changed, so normalize both away. IPv4 "0.0.0.0" stays distinct
    from IPv6 "::" — a listener gaining an address family is a real change.
    """
    address = address.split("%", 1)[0]
    return "::" if address == "*" else address


def _scope(address: str) -> str:
    if address in {"*", "0.0.0.0", "::"}:
        return "wildcard"
    try:
        return "loopback" if ipaddress.ip_address(address).is_loopback else "specific"
    except ValueError:
        return "unknown"


def _extras(tokens: list[str]) -> dict[str, str] | None:
    """The `key:value` tail that -e appends after the six positional columns.

    Returns None if a token is neither that nor the "<->" marker ss ends the line
    with. An unrecognized rendering has to fail the whole parse, the same way an
    unexpected positional column does: the collector's contract is that it either
    understood the output or reports UNKNOWN, never that it guessed.
    """
    extras = {}
    for token in tokens:
        if token == "<->":
            continue
        key, separator, value = token.partition(":")
        if not key or not separator:
            return None
        extras[key] = value
    return extras


def _cgroup(value: str | None) -> str | None:
    """The cgroup owning the socket, or None when there is no usable one.

    ss renders a cgroup it cannot resolve to a path as "unreachable:<id>", which is
    what a kernel socket with no process behind it can look like.
    That id is not an identity worth storing, so it
    is reported as absent and the listener falls back to being known by its port.
    """
    return None if value is None or value.startswith("unreachable") else value


def parse(text: str) -> ParsedOutput:
    listeners = []
    for line in text.splitlines():
        if not line.strip():
            continue
        parts = line.split()
        if len(parts) < 6 or parts[0].lower() not in {"tcp", "udp"}:
            return ParsedOutput.invalid()
        extras = _extras(parts[6:])
        if extras is None:
            return ParsedOutput.invalid()
        try:
            address, port = _endpoint(parts[4])
            if not 0 <= port <= 65535:
                return ParsedOutput.invalid()
        except (ValueError, IndexError):
            return ParsedOutput.invalid()
        address = _canonical(address)
        listeners.append({"protocol": parts[0].lower(), "port": port, "bind_address": address, "bind_scope": _scope(address), "cgroup": _cgroup(extras.get("cgroup"))})
    return ParsedOutput({"listeners": sorted(listeners, key=lambda x: (x["protocol"], x["port"], x["bind_address"]))})


def collect(runner: CommandRunner):
    return command_collector("listeners", runner, COMMAND, parse)

# Security Monitor

Local Linux security monitor for Python 3.11 or newer. The runtime uses only the
Python standard library. It collects systemd services and timers, selected service
configuration, listeners, processes, filesystem usage, ZFS health, apt updates,
and accounts and groups. Changes are compared with a local baseline.

## Requirements

- Linux and Python 3.11 or newer.
- No third-party Python packages are required at runtime. Installation builds the
  package with `setuptools>=68`; running directly from `src/` does not require it.
- For virtual environment installation, Python's `venv` module and pip must be
  available (some distributions package them separately).

Collectors use the following system commands, which must be installed in standard
system directories (`/usr/bin`, `/usr/sbin`, `/bin`, or `/sbin`):

| Command | Purpose |
| --- | --- |
| `systemctl` | System services, selected effective service properties, and timers; requires a running systemd system manager. |
| `ss` | Listening TCP/UDP sockets and socket cgroups. |
| `ps` | Process IDs and executable names. |
| `df` | Filesystem capacity. |
| `getent` | Accounts and groups through the system's name service. |
| `apt` | Available package updates on apt-based distributions, using the existing local package index. |
| `zpool` | ZFS pool health and capacity; requires ZFS and access to it. |

Missing commands, insufficient permissions, unsupported output, or an unavailable
system service produce `UNKNOWN` for the affected collector. Other collectors
continue. A container without systemd will therefore have reduced coverage.
`apt` and `zpool` are needed only for their respective collectors; the monitor does
not install tools, refresh package indexes, or request elevated privileges.

## Run

From the project directory:

```bash
PYTHONPATH=src python3 -m security_monitor.cli \
  --config config/security-monitor.example.toml \
  --state-dir "$HOME/.local/state/security-monitor"
```

Alternatively, install the package in a virtual environment with `python3 -m pip
install .` and use the `security-monitor` command. Package installation requires
setuptools as a build dependency.

Reports are written to `latest.json`, `latest.md`, and `history/` inside the state
directory. The first complete run initializes the baseline. Unavailable collectors
report `UNKNOWN`. Exit code 0 means the report was written, not that the system is
healthy or a notification was delivered; 2 means an error and 3 means another run
holds the state directory lock. History is not automatically pruned.

## Optional systemd service

The files in `config/` are templates for an operator to install. They assume a
noninteractive `securitymon` user and group, the package installed in a virtual
environment at `/opt/security-monitor`, and configuration at
`/etc/security-monitor/config.toml`. Review paths and permissions before installing
and enabling the timer. The service template requires `/dev/zfs`; on systems
without ZFS, adapt and verify its `BindPaths` and `DeviceAllow` settings before use.

## Optional Discord notifications

Discord is disabled by default. To enable it, set `[discord] enabled = true` in a
local configuration and provide `SECURITY_MONITOR_DISCORD_WEBHOOK` through the
environment. The service template reads `/etc/security-monitor/discord.env`;
restrict that file to its administrator and keep it outside the repository.

Notifications include hostname, time, severity, finding titles and collector
availability. Pending security updates are reported as a single warning whose title
includes the number of packages; package names stay in local reports, as does all
other detailed evidence. Apart from that count, finding titles must remain constant
strings without host-specific values.

## Security and scope

Commands use an exact allowlist, absolute executable paths, no shell, timeouts and
output limits. Run the monitor without root privileges. State directories use mode
0700 and report files 0600. Do not commit local configuration, credentials,
baselines or reports. Ignore patterns do not protect files already tracked by Git.

The monitor does not remediate issues, scan networks, update package indexes, or
provide a complete intrusion detection system. It does not inspect sudoers or SSH
authorized keys, and only selected loaded systemd service properties are tracked.

## License

Licensed under the [MIT License](LICENSE). Use, modification, and redistribution,
including commercial use, are permitted subject to retaining the copyright and
permission notice. The software is provided without warranty.

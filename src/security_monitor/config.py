import os
import math
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class Config:
    state_dir: Path = Path("/var/lib/security-monitor")
    timeout: float = 10.0
    output_limit: int = 256_000
    discord_enabled: bool = False
    discord_timeout: float = 5.0

    def __post_init__(self) -> None:
        if not math.isfinite(self.timeout) or not 0 < self.timeout <= 300:
            raise ValueError("command timeout must be between 0 and 300 seconds")
        if not math.isfinite(self.output_limit) or self.output_limit <= 0:
            raise ValueError("command output limit must be a positive finite number of bytes")
        if not math.isfinite(self.discord_timeout) or not 0 < self.discord_timeout <= 60:
            raise ValueError("discord timeout must be between 0 and 60 seconds")


def _finite_number(value: Any, key: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{key} must be a number, got {value!r}")
    number = float(value)
    if not math.isfinite(number):
        raise ValueError(f"{key} must be a finite number, got {value!r}")
    return number


def _strict_bool(value: Any, key: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{key} must be a boolean, got {value!r}")
    return value


def _table(data: dict[str, Any], key: str) -> dict[str, Any]:
    value = data.get(key, {})
    if not isinstance(value, dict):
        raise ValueError(f"[{key}] must be a table, got {value!r}")
    return value


def _non_empty_str(value: Any, key: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{key} must be a non-empty string, got {value!r}")
    return value


def load(path: Path | None) -> Config:
    data = {}
    if path:
        with path.open("rb") as handle:
            data = tomllib.load(handle)
    runtime, discord = _table(data, "runtime"), _table(data, "discord")
    return Config(
        Path(_non_empty_str(runtime.get("state_dir", "/var/lib/security-monitor"), "runtime.state_dir")),
        _finite_number(runtime.get("command_timeout_seconds", 10), "runtime.command_timeout_seconds"),
        int(_finite_number(runtime.get("command_output_limit_bytes", 256_000), "runtime.command_output_limit_bytes")),
        _strict_bool(discord.get("enabled", False), "discord.enabled"),
        _finite_number(discord.get("timeout_seconds", 5), "discord.timeout_seconds"),
    )


def webhook_from_environment() -> str | None:
    return os.environ.get("SECURITY_MONITOR_DISCORD_WEBHOOK")

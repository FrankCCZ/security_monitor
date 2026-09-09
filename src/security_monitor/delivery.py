import json
import math
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable
from security_monitor.redaction import discord_payload


def deliver(report: dict[str, Any], enabled: bool, webhook_url: str | None, timeout: float = 5.0, opener: Callable[..., Any] = urllib.request.urlopen) -> dict[str, str]:
    if not enabled:
        return {"status": "disabled"}
    if not webhook_url:
        return {"status": "not_configured"}
    try:
        if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or not math.isfinite(timeout) or not 0 < timeout <= 60:
            raise ValueError("invalid delivery timeout")
        parsed = urllib.parse.urlparse(webhook_url)
        if parsed.scheme != "https" or parsed.hostname not in {"discord.com", "discordapp.com"}:
            return {"status": "invalid_configuration"}
        request = urllib.request.Request(webhook_url, data=json.dumps(discord_payload(report)).encode(), headers={"Content-Type": "application/json", "User-Agent": "security-monitor/0.1"}, method="POST")
        with opener(request, timeout=timeout) as response:
            return {"status": "sent" if 200 <= response.status < 300 else "failed"}
    except urllib.error.HTTPError as exc:
        exc.close()
        return {"status": "failed"}
    except (OSError, ValueError, TypeError, urllib.error.URLError, TimeoutError):
        return {"status": "failed"}

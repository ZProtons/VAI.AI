"""Amass wrapper — passive/active subdomain enumeration."""
from __future__ import annotations

import re

from ..config import get_settings
from .base import BaseTool, OnLine

_settings = get_settings()

# Amass prints lines like: "www.example.com 1.2.3.4" or just "www.example.com".
_DOMAIN_RE = re.compile(r"^([a-zA-Z0-9._-]+\.[a-zA-Z]{2,})$")


class AmassTool(BaseTool):
    """Runs `amass enum` to enumerate subdomains."""

    name = "amass"

    def __init__(self, on_line: OnLine | None = None) -> None:
        super().__init__(
            _settings.amass_path,
            timeout=_settings.tool_timeout_seconds,
            on_line=on_line,
        )

    def build_command(
        self,
        domain: str,
        flags: list[str] | None = None,
        output_file: str | None = None,
        **kwargs,
    ) -> list[str]:
        cmd = [self.binary, "enum", "-d", domain, "-silent"]
        if flags:
            cmd.extend(flags)
        if output_file:
            cmd.extend(["-o", output_file])
        return cmd

    def parse_line(self, line: str) -> dict | None:
        line = line.strip()
        if not line or line.startswith("["):
            return None
        # Line may be "host ip" or "host".
        parts = line.split()
        host = parts[0].strip().rstrip(".")
        if not _DOMAIN_RE.match(host):
            return None
        ip = parts[1] if len(parts) > 1 and ":" not in parts[1] else None
        return {"hostname": host, "ip": ip, "source": "amass"}

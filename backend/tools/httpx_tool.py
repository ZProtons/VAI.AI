"""httpx wrapper — live host probing and technology fingerprinting."""
from __future__ import annotations

import json
import re

from ..config import get_settings
from .base import BaseTool, OnLine

_settings = get_settings()

# httpx -json emits one JSON object per line: {"url":..., "status_code":...,
# "title":..., "tech":[...], "host":..., "webserver":...}


class HttpxTool(BaseTool):
    """Runs `httpx` to find live hosts and fingerprint tech."""

    name = "httpx"

    def __init__(self, on_line: OnLine | None = None) -> None:
        super().__init__(
            _settings.httpx_path,
            timeout=_settings.tool_timeout_seconds,
            on_line=on_line,
        )

    def build_command(
        self,
        hosts_file: str,
        flags: list[str] | None = None,
        **kwargs,
    ) -> list[str]:
        cmd = [self.binary, "-l", hosts_file, "-json", "-silent"]
        if flags:
            cmd.extend(flags)
        # Default sensible flags for fingerprinting.
        defaults = ["-title", "-tech-detect", "-status-code", "-follow-redirects", "-timeout", "10"]
        for d in defaults:
            if d not in cmd:
                cmd.append(d)
        return cmd

    def parse_line(self, line: str) -> dict | None:
        line = line.strip()
        if not line or not line.startswith("{"):
            return None
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            return None
        tech = data.get("tech") or []
        if isinstance(tech, str):
            tech = [tech]
        return {
            "url": data.get("url"),
            "hostname": data.get("host") or (data.get("url") or "").split("//")[-1],
            "ip": data.get("ip"),
            "status_code": data.get("status_code"),
            "title": data.get("title"),
            "tech": tech,
            "webserver": data.get("webserver"),
            "cdn": data.get("cdn"),
            "source": "httpx",
        }

"""Subfinder wrapper — passive subdomain discovery."""
from __future__ import annotations

from ..config import get_settings
from .base import BaseTool, OnLine

_settings = get_settings()


class SubfinderTool(BaseTool):
    """Runs `subfinder` to enumerate subdomains for a domain."""

    name = "subfinder"

    def __init__(self, on_line: OnLine | None = None) -> None:
        super().__init__(
            _settings.subfinder_path,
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
        cmd = [self.binary, "-d", domain, "-silent"]
        if flags:
            cmd.extend(flags)
        if output_file:
            cmd.extend(["-o", output_file])
        return cmd

    def parse_line(self, line: str) -> dict | None:
        line = line.strip()
        if not line or line.startswith("["):
            return None
        return {"hostname": line, "source": "subfinder"}

"""Katana wrapper — web crawler for interesting paths/endpoints."""
from __future__ import annotations

from ..config import get_settings
from .base import BaseTool, OnLine

_settings = get_settings()


class KatanaTool(BaseTool):
    """Runs `katana` to crawl live hosts and collect paths."""

    name = "katana"

    def __init__(self, on_line: OnLine | None = None) -> None:
        super().__init__(
            _settings.katana_path,
            timeout=_settings.tool_timeout_seconds,
            on_line=on_line,
        )

    def build_command(
        self,
        hosts_file: str,
        depth: int = 3,
        flags: list[str] | None = None,
        **kwargs,
    ) -> list[str]:
        cmd = [self.binary, "-list", hosts_file, "-silent", "-d", str(depth)]
        if flags:
            cmd.extend(flags)
        return cmd

    def parse_line(self, line: str) -> dict | None:
        line = line.strip()
        if not line or line.startswith("["):
            return None
        return {"url": line, "source": "katana"}

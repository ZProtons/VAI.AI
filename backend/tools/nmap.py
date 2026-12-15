"""Nmap wrapper — port/service/OS discovery via the nmap binary + XML output.

We use the native binary with `-oX -` (XML to stdout) rather than the
`python-nmap` library: it avoids a heavy dependency, is more reliable for
service/version/OS detection, and keeps parity with the other tool wrappers.
"""
from __future__ import annotations

import asyncio
import xml.etree.ElementTree as ET

from ..config import get_settings
from .base import BaseTool, OnLine, ToolResult

_settings = get_settings()


class NmapTool(BaseTool):
    """Runs `nmap` and parses XML output into structured host/port records."""

    name = "nmap"

    def __init__(self, on_line: OnLine | None = None) -> None:
        super().__init__(
            _settings.nmap_path,
            timeout=_settings.tool_timeout_seconds,
            on_line=on_line,
        )

    def build_command(
        self,
        target: str,
        flags: list[str] | None = None,
        **kwargs,
    ) -> list[str]:
        cmd = [self.binary, "-oX", "-"]
        if flags:
            cmd.extend(flags)
        else:
            # Defaults: service/version detection + default scripts, top 1000.
            cmd.extend(["-sV", "-sC", "--top-ports", "1000", "-T4"])
        cmd.append(target)
        return cmd

    async def run(self, **kwargs) -> ToolResult:
        """Run nmap and parse XML output into per-port records."""
        result = await super().run(**kwargs)
        if result.missing:
            return result
        items: list[dict] = []
        if result.stdout.strip().startswith("<"):
            items = self._parse_xml(result.stdout)
        else:
            # Fallback: parse the human-readable table.
            items = self._parse_table(result.stdout)
        result.items = items
        return result

    def _parse_xml(self, xml_text: str) -> list[dict]:
        items: list[dict] = []
        try:
            root = ET.fromstring(xml_text)
        except ET.ParseError:
            return items
        for host in root.findall("host"):
            status = host.find("status")
            if status is not None and status.get("state") != "up":
                continue
            addr_el = host.find("address")
            ip = addr_el.get("addr") if addr_el is not None else None
            hostnames = host.findall("hostnames/hostname")
            hostname = hostnames[0].get("name") if hostnames else ip
            osmatch = host.find("os/osmatch")
            os = osmatch.get("name") if osmatch is not None else None
            for port in host.findall("ports/port"):
                state = port.find("state")
                if state is None or state.get("state") != "open":
                    continue
                proto = port.get("protocol", "tcp")
                portid = int(port.get("portid", 0))
                service_el = port.find("service")
                service = {}
                if service_el is not None:
                    service = {
                        "name": service_el.get("name"),
                        "product": service_el.get("product"),
                        "version": service_el.get("version"),
                        "cpe": service_el.get("cpe"),
                    }
                items.append(
                    {
                        "host": hostname,
                        "ip": ip,
                        "port": portid,
                        "protocol": proto,
                        "state": "open",
                        "service": service,
                        "os": os,
                    }
                )
        return items

    def _parse_table(self, text: str) -> list[dict]:
        """Very small fallback parser for nmap's plain output."""
        items: list[dict] = []
        current_host: dict = {}
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("Nmap scan report for "):
                current_host = {"host": stripped.split("for ", 1)[-1], "ports": []}
                items.append(current_host)
            elif "/" in stripped and "open" in stripped:
                parts = stripped.split()
                if len(parts) >= 2:
                    port = parts[0].split("/")[0]
                    state = parts[1]
                    current_host.setdefault("ports", []).append(
                        {"port": port, "state": state, "service": {}}
                    )
        return [h for h in items if h.get("ports")]

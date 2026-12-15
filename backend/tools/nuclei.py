"""Nuclei wrapper — template-driven vulnerability scanning + template management.

Nuclei runs with `-json` output so each finding arrives as one JSON object
per line. The wrapper also lists available templates in the local library and
manages the ai_generated / custom template directories.
"""
from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path

from ..config import get_settings
from .base import BaseTool, OnLine, ToolResult

_settings = get_settings()


class NucleiTool(BaseTool):
    """Runs `nuclei` against a set of targets."""

    name = "nuclei"

    def __init__(self, on_line: OnLine | None = None) -> None:
        super().__init__(
            _settings.nuclei_path,
            timeout=_settings.tool_timeout_seconds,
            on_line=on_line,
        )

    def build_command(
        self,
        targets_file: str | None = None,
        templates: list[str] | None = None,
        template_dir: str | None = None,
        flags: list[str] | None = None,
        severity: list[str] | None = None,
        rate_limit: int | None = None,
        **kwargs,
    ) -> list[str]:
        cmd = [self.binary, "-json", "-silent", "-no-color"]
        if targets_file:
            cmd.extend(["-l", targets_file])
        if templates:
            cmd.extend(["-t", ",".join(templates)])
        if template_dir:
            cmd.extend(["-t", template_dir])
        if severity:
            cmd.extend(["-severity", ",".join(severity)])
        if rate_limit:
            cmd.extend(["-rate-limit", str(rate_limit)])
        if flags:
            cmd.extend(flags)
        return cmd

    def parse_line(self, line: str) -> dict | None:
        line = line.strip()
        if not line or not line.startswith("{"):
            return None
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            return None
        info = data.get("info") or {}
        matcher = data.get("matcher-name")
        extracted = data.get("extracted-results") or data.get("extractor")
        refs = info.get("reference") or data.get("reference")
        if isinstance(refs, list):
            refs = ", ".join(refs)
        return {
            "template_id": data.get("template-id") or data.get("templateID") or "",
            "template_name": info.get("name", ""),
            "severity": info.get("severity", "info"),
            "matcher_name": matcher,
            "target": data.get("host") or data.get("matched-at") or data.get("url", ""),
            "matched_at": data.get("matched-at"),
            "description": info.get("description"),
            "reference": refs,
            "extracted": extracted,
            "raw": line,
            "tags": info.get("tags") or [],
            "classification": info.get("classification"),
        }


# --- Template library management -------------------------------------------


def _template_dir() -> Path:
    return Path(_settings.nuclei_templates_dir)


def library_templates() -> list[dict]:
    """List templates in the default nuclei library (by relative path)."""
    lib = Path.home() / ".local" / "share" / "nuclei" / "templates"
    if not lib.exists():
        lib = Path.home() / ".config" / "nuclei" / "templates"
    out: list[dict] = []
    if lib.exists():
        for p in sorted(lib.rglob("*.yaml")):
            rel = p.relative_to(lib).as_posix()
            out.append({"path": rel, "source": "library"})
    return out


def ai_templates() -> list[dict]:
    """List AI-generated / custom templates."""
    out: list[dict] = []
    for base, source in (
        (Path(_settings.nuclei_ai_generated_dir), "ai_generated"),
        (Path(_settings.nuclei_custom_dir), "custom"),
    ):
        if base.exists():
            for p in sorted(base.rglob("*.yaml")):
                out.append({"path": str(p), "source": source})
    return out


def save_template(content: str, name: str | None = None, source: str = "ai_generated") -> Path:
    """Persist a Nuclei YAML template and return its path."""
    base = (
        Path(_settings.nuclei_ai_generated_dir)
        if source == "ai_generated"
        else Path(_settings.nuclei_custom_dir)
    )
    base.mkdir(parents=True, exist_ok=True)
    # Derive a safe filename from the template id if not provided.
    if not name:
        m = re.search(r"^id:\s*[\"']?([\w.-]+)", content, re.MULTILINE)
        name = m.group(1) if m else "ai_template"
    safe = re.sub(r"[^a-zA-Z0-9_.-]", "_", name)
    path = base / f"{safe}.yaml"
    path.write_text(content)
    return path


async def update_templates() -> ToolResult:
    """Run `nuclei -update-templates` to refresh the template library."""
    tool = NucleiTool()
    proc = await asyncio.create_subprocess_exec(
        tool.binary,
        "-update-templates",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    out, err = await proc.communicate()
    return ToolResult(
        name="nuclei-update",
        success=proc.returncode == 0,
        stdout=out.decode(errors="replace"),
        stderr=err.decode(errors="replace"),
        returncode=proc.returncode,
    )

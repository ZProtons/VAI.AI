"""Base class for external tool wrappers.

Every tool wrapper:
  - builds an argv command from config + flags
  - runs the binary via subprocess (async)
  - streams stdout/stderr line-by-line to an on_line callback (event bus)
  - enforces a timeout
  - returns structured output
  - degrades gracefully when the binary is missing or fails
"""
from __future__ import annotations

import asyncio
import logging
import shutil
from dataclasses import dataclass, field
from typing import Awaitable, Callable, Iterable

log = logging.getLogger(__name__)

OnLine = Callable[[str], Awaitable[None] | None]


@dataclass
class ToolResult:
    """Structured result of running a tool."""

    name: str
    success: bool
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False
    missing: bool = False
    items: list[dict] = field(default_factory=list)
    returncode: int | None = None

    def to_dict(self) -> dict:
        return {
            "tool": self.name,
            "success": self.success,
            "timed_out": self.timed_out,
            "missing": self.missing,
            "returncode": self.returncode,
            "item_count": len(self.items),
            "items": self.items,
        }


class BaseTool:
    """Async subprocess wrapper with line streaming."""

    name = "base"

    def __init__(
        self,
        binary: str,
        timeout: int = 900,
        on_line: OnLine | None = None,
    ) -> None:
        self.binary = binary
        self.timeout = timeout
        self.on_line = on_line

    # --- Subclass hooks ----------------------------------------------------

    def build_command(self, **kwargs) -> list[str]:
        """Return the argv to execute. Subclasses must implement."""
        raise NotImplementedError

    def parse_line(self, line: str) -> dict | None:
        """Parse a single stdout line into a structured item (optional)."""
        return None

    # --- Execution ---------------------------------------------------------

    def binary_available(self) -> bool:
        return shutil.which(self.binary) is not None

    async def run(self, **kwargs) -> ToolResult:
        """Run the tool, streaming lines, returning a ToolResult."""
        cmd = self.build_command(**kwargs)
        if not self.binary_available():
            log.warning("tool binary not found: %s", self.binary)
            return ToolResult(
                name=self.name,
                success=False,
                missing=True,
                stderr=f"binary '{self.binary}' not found on PATH",
            )

        log.info("running %s: %s", self.name, " ".join(cmd))
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except (OSError, PermissionError) as exc:
            return ToolResult(name=self.name, success=False, stderr=str(exc))

        stdout_lines: list[str] = []
        stderr_lines: list[str] = []
        items: list[dict] = []
        timed_out = False

        async def _drain() -> None:
            nonlocal timed_out
            assert proc.stdout is not None
            assert proc.stderr is not None

            async def _read_stream(stream, lines: list[str], is_stderr: bool) -> None:
                assert stream is not None
                async for raw in stream:
                    line = raw.decode(errors="replace").rstrip("\n")
                    lines.append(line)
                    if not is_stderr:
                        item = self.parse_line(line)
                        if item is not None:
                            items.append(item)
                        if self.on_line:
                            res = self.on_line(line)
                            if res is not None:
                                await res
                    else:
                        if self.on_line and line.strip():
                            pass

            try:
                await asyncio.gather(
                    _read_stream(proc.stdout, stdout_lines, False),
                    _read_stream(proc.stderr, stderr_lines, True),
                )
            except asyncio.CancelledError:
                raise

        try:
            await asyncio.wait_for(_drain(), timeout=self.timeout)
        except asyncio.TimeoutError:
            timed_out = True
            proc.kill()
            log.warning("%s timed out after %ss", self.name, self.timeout)

        returncode = await proc.wait()
        result = ToolResult(
            name=self.name,
            success=(returncode == 0 and not timed_out),
            stdout="\n".join(stdout_lines),
            stderr="\n".join(stderr_lines),
            timed_out=timed_out,
            items=items,
            returncode=returncode,
        )
        log.info(
            "%s finished: rc=%s items=%s timed_out=%s",
            self.name,
            returncode,
            len(items),
            timed_out,
        )
        return result


def ensure_tools(tool_names: Iterable[str]) -> dict[str, bool]:
    """Report which of the named binaries are available."""
    return {name: shutil.which(name) is not None for name in tool_names}

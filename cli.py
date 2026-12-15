"""VAI.AI command-line interface.

Runs the full scan pipeline directly (no web stack) and prints a live stage
view, the findings, and where the report was written. Use this to verify the
pipeline end-to-end before relying on the browser dashboard.

Usage:
    python3 cli.py scan example.com --profile quick
    python3 cli.py scan 127.0.0.1 --profile quick --offline
    python3 cli.py list
    python3 cli.py show <scan_id>
    python3 cli.py report <scan_id>
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from datetime import datetime, timezone

# Make `backend.*` importable when run from the repo root.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Route backend/tool logs (incl. "running nmap: ...") to stderr at INFO so
# the live stage view on stdout stays clean.
import logging  # noqa: E402

logging.basicConfig(
    level=logging.INFO,
    stream=sys.stderr,
    format="%(asctime)s %(name)s: %(levelname)s %(message)s",
)

# Ensure stdout is line-buffered so `| tee` shows live progress.
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(line_buffering=True)

from backend.core.events import event_bus  # noqa: E402
from backend.core.pipeline import run_pipeline  # noqa: E402
from backend.database import Scan, async_session, init_db  # noqa: E402


# --- Live event printer -----------------------------------------------------


class _StagePrinter:
    """Subscribes to a scan's live events and renders a rolling view."""

    STAGES = [
        "recon_planner", "subfinder", "amass", "httpx", "katana",
        "scan_strategist", "nmap", "template_selector", "nuclei",
        "nuclei_generated", "triage", "report",
    ]

    def __init__(self, scan_id: str, quiet: bool = False) -> None:
        self.scan_id = scan_id
        self.quiet = quiet
        self.last_stage = "idle"
        self.progress = 0
        self._stop = asyncio.Event()

    async def run(self) -> None:
        try:
            async for event in event_bus.subscribe(self.scan_id):
                etype = event.get("type")
                if etype == "stage":
                    stage = event.get("stage")
                    progress = event.get("progress", self.progress)
                    self.last_stage = stage
                    self.progress = progress if progress is not None else self.progress
                    if not self.quiet:
                        print(
                            f"  \u00b7 {stage:<16} {self.progress:>3}%  "
                            f"{event.get('message','')[:70]}"
                        )
                elif etype == "template_generated":
                    if not self.quiet:
                        print(
                            f"  \u2192 AI generated Nuclei template "
                            f"'{event.get('name')}'"
                        )
                elif etype == "done":
                    if not self.quiet:
                        print(
                            f"\u2705 {event.get('status')} — "
                            f"{event.get('finding_count')} findings, "
                            f"llm_used={event.get('llm_used')}"
                        )
                    self._stop.set()
                elif etype == "error":
                    if not self.quiet:
                        print(f"\u274c {event.get('message')}")
                    self._stop.set()
        except asyncio.CancelledError:
            pass

    def stop(self) -> None:
        self._stop.set()


# --- Commands ----------------------------------------------------------------


async def cmd_scan(target: str, profile: str, offline: bool, quiet: bool,
                   json_out: bool) -> int:
    """Create a scan and run it live, printing stages and results."""
    if offline:
        from backend.config import get_settings

        get_settings().llm_offline = True

    await init_db()

    async with async_session() as db:
        scan = Scan(target=target, profile=profile, status="pending")
        db.add(scan)
        await db.commit()
        await db.refresh(scan)
        scan_id = scan.id

    printer = _StagePrinter(scan_id, quiet=quiet)
    from backend.core.task_queue import task_runner

    printer_task = asyncio.create_task(printer.run())
    task_runner.start(scan_id, run_pipeline(scan_id))

    # Wait for the pipeline to finish (task_runner clears itself on done).
    while task_runner.is_running(scan_id) and not printer._stop.is_set():
        await asyncio.sleep(0.5)
    printer.stop()
    await printer_task

    # Final DB state.
    async with async_session() as db:
        scan = await db.get(Scan, scan_id)
        state = scan.to_dict() if scan else {}

    findings = []
    targets = []
    async with async_session() as db:
        from backend.database import Finding, Target

        findings = [
            dict(r)
            for r in (
                await db.execute(Finding.__table__.select().where(Finding.scan_id == scan_id))
            ).mappings().all()
        ]
        targets = [
            dict(r)
            for r in (
                await db.execute(Target.__table__.select().where(Target.scan_id == scan_id))
            ).mappings().all()
        ]

    print(f"\nScan {scan_id}  status={state.get('status')}  "
          f"targets={len(targets)}  findings={len(findings)}")
    if not quiet:
        for t in targets[:30]:
            tech = ", ".join((t.get("tech") or [])[:3])
            print(
                f"    target {t.get('hostname')} "
                f"{('live HTTP ' + str(t.get('status_code'))) if t.get('status_code') else ''} "
                f"{('[' + tech + ']') if tech else ''}"
            )
        for f in sorted(findings, key=lambda x: x.get("ai_score") or 0, reverse=True)[:40]:
            sev = f.get("ai_severity") or f.get("severity")
            print(
                f"    [{sev}] {f.get('template_name') or f.get('template_id')} "
                f"on {f.get('target')}  (score {f.get('ai_score')})"
            )
            if f.get("explanation") and not quiet:
                print(f"         {f.get('explanation')}")

    if json_out:
        print(json.dumps(
            {"scan": state, "targets": targets, "findings": findings},
            indent=2, default=str,
        ))
    return 0 if state.get("status") == "completed" else 1


async def cmd_list() -> int:
    await init_db()
    async with async_session() as db:
        rows = (await db.execute(Scan.__table__.select().order_by(Scan.created_at.desc())
                                 .limit(50))).mappings().all()
    print(f"{'ID':<34} {'STATUS':<10} {'PROF':<10} {'CREATED':<24} TARGET")
    for r in rows:
        created = r.get("created_at")
        created = created.isoformat() if created else ""
        print(
            f"{r.get('id'):<34} {r.get('status'):<10} {r.get('profile'):<10} "
            f"{created:<24} {r.get('target')}"
        )
    return 0


async def cmd_show(scan_id: str) -> int:
    await init_db()
    async with async_session() as db:
        scan = await db.get(Scan, scan_id)
    if not scan:
        print(f"scan {scan_id} not found", file=sys.stderr)
        return 1
    print(json.dumps(scan.to_dict(), indent=2, default=str))
    return 0


async def cmd_report(scan_id: str) -> int:
    await init_db()
    from backend.core.reports import generate_report

    meta = await generate_report(scan_id)
    print(json.dumps(meta, indent=2, default=str))
    return 0


def main() -> int:
    p = argparse.ArgumentParser(prog="vai", description="VAI.AI CLI scanner")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="run a full scan")
    s.add_argument("target")
    s.add_argument("--profile", default="quick", choices=["stealth", "quick", "aggressive"])
    s.add_argument("--offline", action="store_true", help="skip LLM; use heuristics")
    s.add_argument("--quiet", action="store_true")
    s.add_argument("--json", action="store_true", help="emit full JSON at the end")

    sub.add_parser("list", help="list recent scans")
    sh = sub.add_parser("show", help="show a scan's stored state")
    sh.add_argument("scan_id")
    r = sub.add_parser("report", help="regenerate a scan's report")
    r.add_argument("scan_id")

    args = p.parse_args()
    try:
        if args.cmd == "scan":
            return asyncio.run(cmd_scan(args.target, args.profile, args.offline,
                                        args.quiet, args.json))
        if args.cmd == "list":
            return asyncio.run(cmd_list())
        if args.cmd == "show":
            return asyncio.run(cmd_show(args.scan_id))
        if args.cmd == "report":
            return asyncio.run(cmd_report(args.scan_id))
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())

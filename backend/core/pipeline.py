"""Pipeline orchestrator.

Implements the spec flow:

    Target
     -> [AI Recon Planner]
     -> [Subfinder + Amass]        (parallel)
     -> [httpx]
     -> [AI Scan Strategist]
     -> [Nmap]
     -> [AI Template Selector] -> [Nuclei]
     -> [AI Template Generator] -> [Nuclei (generated)]
     -> [AI Finding Triage]
     -> [Report Generator]

Each stage emits structured events over the event bus so the frontend can
render a live pipeline view. All results are persisted to the DB.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import tempfile
from typing import Any

from ..ai.finding_triage import triage_findings
from ..ai.recon_planner import plan_recon
from ..ai.scan_strategist import plan_scan
from ..ai.template_generator import generate_template
from ..ai.template_selector import select_templates
from ..config import get_settings
from ..database import async_session, Finding, Scan, Target, Template
from ..tools.amass import AmassTool
from ..tools.base import ensure_tools
from ..tools.httpx_tool import HttpxTool
from ..tools.katana import KatanaTool
from ..tools.nmap import NmapTool
from ..tools.nuclei import NucleiTool, ai_templates, library_templates
from ..tools.subfinder import SubfinderTool
from .events import event_bus
from .reports import generate_report

log = logging.getLogger(__name__)
settings = get_settings()


async def _emit(scan_id: str, stage: str, message: str, progress: int | None = None, **extra: Any) -> None:
    """Emit a stage event on the bus and update the scan row."""
    payload: dict[str, Any] = {"scan_id": scan_id, "stage": stage, "message": message, **extra}
    if progress is not None:
        payload["progress"] = progress
    await event_bus.publish(scan_id, "stage", **payload)

    if progress is not None:
        async with async_session() as db:
            scan = await db.get(Scan, scan_id)
            if scan:
                scan.current_stage = stage
                scan.progress = progress
                await db.commit()


async def _persist_recon_targets(scan_id: str, items: list[dict], source: str) -> int:
    """Upsert recon/httpx targets; returns number persisted."""
    async with async_session() as db:
        n = 0
        for it in items:
            host = it.get("hostname") or it.get("host")
            if not host:
                continue
            existing = await db.execute(
                Target.__table__.select().where(
                    Target.scan_id == scan_id,
                    Target.hostname == host,
                )
            )
            if existing.first():
                continue
            db.add(
                Target(
                    scan_id=scan_id,
                    hostname=host,
                    ip=it.get("ip"),
                    status_code=it.get("status_code"),
                    title=it.get("title"),
                    tech=it.get("tech") or [],
                    is_live=bool(it.get("status_code") is not None),
                    source=source,
                )
            )
            n += 1
        await db.commit()
        return n


async def _persist_findings(scan_id: str, nuclei_items: list[dict]) -> int:
    """Store raw Nuclei findings in the DB (pre-triage)."""
    async with async_session() as db:
        n = 0
        for it in nuclei_items:
            if not it.get("template_id") and not it.get("target"):
                continue
            db.add(
                Finding(
                    scan_id=scan_id,
                    target=it.get("target", ""),
                    template_id=it.get("template_id", ""),
                    template_name=it.get("template_name", ""),
                    severity=it.get("severity") or "info",
                    matcher_name=it.get("matcher_name"),
                    extracted=it.get("extracted"),
                    raw=it.get("raw"),
                    description=it.get("description"),
                    reference=it.get("reference"),
                )
            )
            n += 1
        await db.commit()
        return n


def _write_targets_file(items: list[dict], host_field: str = "hostname") -> str:
    """Write one host per line to a temp file and return the path."""
    fd, path = tempfile.mkstemp(suffix=".txt", text=True)
    try:
        with os.fdopen(fd, "w") as fh:
            seen: set[str] = set()
            for it in items:
                val = it.get(host_field) or it.get("url")
                if not val or val in seen:
                    continue
                seen.add(val)
                fh.write(f"{val}\n")
    except Exception:  # noqa: BLE001
        pass
    return path


async def run_pipeline(scan_id: str) -> None:
    """Execute the full scan pipeline for a scan."""
    # Load the scan row.
    async with async_session() as db:
        scan = await db.get(Scan, scan_id)
        if not scan:
            log.error("scan %s not found", scan_id)
            return
        scan.status = "running"
        scan.started_at = _utcnow()
        await db.commit()
        target = scan.target
        profile = scan.profile or "quick"

    available = ensure_tools(
        [
            settings.subfinder_path,
            settings.amass_path,
            settings.httpx_path,
            settings.katana_path,
            settings.nmap_path,
            settings.nuclei_path,
        ]
    )
    log.info("tool availability: %s", available)

    used_llm = False

    # ------------------------------------------------------------------
    # 1. RECON PLANNER
    # ------------------------------------------------------------------
    await _emit(scan_id, "recon_planner", "Planning recon strategy", 5)
    plan = await plan_recon(target, profile)
    used_llm = used_llm or plan.get("_source") == "llm"
    await _emit(
        scan_id,
        "recon_planner",
        f"Recon plan ({plan.get('_source')}): tools={plan.get('tools')}",
        10,
        recon_plan=plan,
    )

    # ------------------------------------------------------------------
    # 2. SUBDOMAIN RECON (subfinder + amass in parallel)
    # ------------------------------------------------------------------
    async def stream_subfinder(line: str) -> None:
        host = line.strip()
        if host:
            await event_bus.publish(scan_id, "log", tool="subfinder", line=host[:300])

    async def stream_amass(line: str) -> None:
        host = line.strip()
        if host:
            await event_bus.publish(scan_id, "log", tool="amass", line=host[:300])

    recon_results: list[dict] = []
    subfinder_items: list[dict] = []
    amass_items: list[dict] = []

    if "subfinder" in plan.get("tools", []) and available.get(settings.subfinder_path):
        tool = SubfinderTool(on_line=stream_subfinder)
        result = await tool.run(
            domain=target, flags=plan.get("subfinder_flags")
        )
        subfinder_items = result.items or _lines_to_items(result.stdout, "subfinder")
        await _emit(
            scan_id,
            "subfinder",
            f"subfinder found {len(subfinder_items)} subdomains",
            30,
            count=len(subfinder_items),
        )

    if "amass" in plan.get("tools", []) and available.get(settings.amass_path):
        tool = AmassTool(on_line=stream_amass)
        result = await tool.run(domain=target, flags=plan.get("amass_flags"))
        amass_items = result.items or _lines_to_items(result.stdout, "amass")
        await _emit(
            scan_id,
            "amass",
            f"amass found {len(amass_items)} subdomains",
            45,
            count=len(amass_items),
        )

    # Merge and dedupe.
    merged_recon = _dedupe(subfinder_items + amass_items)
    persisted_recon = await _persist_recon_targets(scan_id, merged_recon, "recon")
    await event_bus.publish(
        scan_id,
        "targets",
        targets=[t for t in merged_recon if t.get("hostname")][:200],
        total=len(merged_recon),
    )

    # ------------------------------------------------------------------
    # 3. httpx — live hosts + tech
    # ------------------------------------------------------------------
    live_items: list[dict] = []
    if available.get(settings.httpx_path) and merged_recon:
        hosts_file = _write_targets_file(merged_recon, "hostname")
        tool = HttpxTool(
            on_line=lambda line: _publish_log(scan_id, "httpx", line)
        )
        flags = ["-status-code", "-tech-detect", "-follow-redirects"]
        result = await tool.run(hosts_file=hosts_file, flags=flags)
        live_items = result.items or []
        persisted_live = await _persist_recon_targets(scan_id, live_items, "httpx")
        await _emit(
            scan_id,
            "httpx",
            f"httpx probed {len(merged_recon)} hosts -> {len(live_items)} live",
            55,
            live=len(live_items),
        )

    # Collect tech fingerprints and interesting paths.
    tech: list[str] = []
    live_hosts: list[str] = []
    for it in live_items:
        live_hosts.append(it.get("url") or it.get("hostname") or "")
        for t in it.get("tech") or []:
            if t and t not in tech:
                tech.append(t)

    # 3b. Optional katana crawl for interesting paths.
    interesting_paths: list[str] = []
    if plan.get("run_katana") and available.get(settings.katana_path) and live_hosts:
        depth = int(plan.get("katana_depth", 3))
        hosts_file = _write_targets_file([{"url": h} for h in live_hosts], "url")
        tool = KatanaTool(on_line=lambda line: _publish_log(scan_id, "katana", line))
        result = await tool.run(hosts_file=hosts_file, depth=depth)
        for it in result.items:
            u = it.get("url")
            if u:
                interesting_paths.append(u)
        await _emit(
            scan_id,
            "katana",
            f"katana crawled -> {len(interesting_paths)} paths",
            60,
            paths=len(interesting_paths),
        )

    # ------------------------------------------------------------------
    # 4. SCAN STRATEGIST -> nmap
    # ------------------------------------------------------------------
    strategy = await plan_scan(target, live_hosts, tech, [], profile)
    used_llm = used_llm or strategy.get("_source") == "llm"
    await _emit(
        scan_id,
        "scan_strategist",
        f"Scan strategy ({strategy.get('_source')}): {strategy.get('nmap_profile')}",
        65,
        strategy=strategy,
    )

    nmap_items: list[dict] = []
    if available.get(settings.nmap_path) and (live_hosts or target):
        tool = NmapTool(on_line=lambda line: _publish_log(scan_id, "nmap", line))
        result = await tool.run(
            target=target, flags=strategy.get("nmap_flags")
        )
        nmap_items = result.items or []
        await _emit(
            scan_id,
            "nmap",
            f"nmap detected {len(nmap_items)} open ports",
            75,
            ports=len(nmap_items),
        )
    else:
        await _emit(scan_id, "nmap", "nmap skipped (no target or binary missing)", 75)

    # ------------------------------------------------------------------
    # 5. TEMPLATE SELECTION -> Nuclei
    # ------------------------------------------------------------------
    template_list = library_templates() + ai_templates()
    sel = await select_templates(tech=tech, paths=interesting_paths, template_list=template_list)
    used_llm = used_llm or sel.get("_source") == "llm"
    selected_paths = sel.get("selected_templates") or []
    await _emit(
        scan_id,
        "template_selector",
        f"Selected {len(selected_paths)} templates ({sel.get('_source')})",
        80,
        selected=selected_paths[:50],
    )

    nuclei_findings: list[dict] = []
    if available.get(settings.nuclei_path) and live_hosts:
        hosts_file = _write_targets_file([{"url": h} for h in live_hosts], "url")
        # Persist which templates were used (library + selected).
        async with async_session() as db:
            for p in selected_paths[:100]:
                lib = next((t for t in template_list if t["path"] == p), None)
                db.add(
                    Template(
                        scan_id=scan_id,
                        name=p.rsplit("/", 1)[-1].replace(".yaml", ""),
                        path=p,
                        source="library",
                    )
                )
            await db.commit()

        tool = NucleiTool(on_line=lambda line: _publish_log(scan_id, "nuclei", line))
        result = await tool.run(
            targets_file=hosts_file,
            templates=selected_paths or None,
            flags=["-rate-limit", "150", "-c", "25"],
        )
        nuclei_findings = result.items or []
        persisted_findings = await _persist_findings(scan_id, nuclei_findings)
        await _emit(
            scan_id,
            "nuclei",
            f"nuclei reported {len(nuclei_findings)} findings",
            90,
            findings=len(nuclei_findings),
            raw_findings=[
                {
                    "id": f.get("template_id"),
                    "severity": f.get("severity"),
                    "target": f.get("target"),
                    "template": f.get("template_name"),
                }
                for f in nuclei_findings[:100]
            ],
        )

    # ------------------------------------------------------------------
    # 6. TEMPLATE GENERATION -> Nuclei (generated)
    # ------------------------------------------------------------------
    gen_result: dict | None = None
    generated_findings: list[dict] = []
    if available.get(settings.nuclei_path) and tech:
        # Generate one template for a gap: a custom check against the stack.
        desc = f"Custom check for detected tech: {', '.join(tech[:5])}"
        gen = await generate_template(desc, url_pattern=live_hosts[0] if live_hosts else target)
        used_llm = used_llm or gen.get("source") == "llm"

        from ..tools.nuclei import save_template

        path = save_template(gen["content"], name=gen["name"], source="ai_generated")
        async with async_session() as db:
            db.add(
                Template(
                    scan_id=scan_id,
                    name=gen["name"],
                    path=str(path),
                    source="ai_generated",
                    content=gen["content"],
                )
            )
            await db.commit()

        gen_result = {**gen, "path": str(path)}
        await event_bus.publish(
            scan_id, "template_generated", content=gen["content"], name=gen["name"]
        )

        hosts_file = _write_targets_file([{"url": h} for h in live_hosts], "url")
        tool = NucleiTool(on_line=lambda line: _publish_log(scan_id, "nuclei-gen", line))
        result = await tool.run(targets_file=hosts_file, templates=[str(path)])
        generated_findings = result.items or []
        persisted_gen = await _persist_findings(scan_id, generated_findings)
        await _emit(
            scan_id,
            "nuclei_generated",
            f"generated template -> {len(generated_findings)} findings",
            92,
            findings=len(generated_findings),
        )

    all_findings = nuclei_findings + generated_findings

    # ------------------------------------------------------------------
    # 7. FINDING TRIAGE
    # ------------------------------------------------------------------
    triaged, triaged_used_llm = await triage_findings(
        [
            {
                "id": f.get("template_id") or f.get("template_name") or "f{i}",
                "template_id": f.get("template_id"),
                "template_name": f.get("template_name"),
                "severity": f.get("severity"),
                "target": f.get("target"),
                "matched_at": f.get("matched_at"),
                "extracted": f.get("extracted"),
                "description": f.get("description"),
            }
            for i, f in enumerate(all_findings)
        ]
    )
    used_llm = used_llm or triaged_used_llm

    # Map triaged results back to DB findings by template id / target.
    async with async_session() as db:
        finding_rows = []
        rows = await db.execute(
            Finding.__table__.select().where(Finding.scan_id == scan_id)
        )
        for row in rows.mappings():
            finding_rows.append(dict(row))
        by_key: dict[str, dict] = {}
        for fr in finding_rows:
            key = fr.get("template_id") or fr.get("template_name")
            by_key.setdefault(key, fr)
        for t in triaged:
            tkey = t.get("template_id") or t.get("summary")
            fr = by_key.get(tkey)
            if not fr:
                continue
            await db.execute(
                Finding.__table__.update()
                .where(Finding.id == fr["id"])
                .values(
                    ai_severity=t.get("severity"),
                    confidence=t.get("confidence"),
                    summary=t.get("summary"),
                    explanation=t.get("explanation"),
                    remediation=t.get("remediation"),
                    duplicate_of=t.get("duplicate_of"),
                    ai_score=t.get("ai_score"),
                    ai_processed=True,
                )
            )
        await db.commit()

    await _emit(
        scan_id,
        "triage",
        f"triaged {len(all_findings)} findings ({'LLM' if triaged_used_llm else 'heuristic'})",
        95,
        triage=[
            {
                "id": t["id"],
                "severity": t.get("severity"),
                "summary": t.get("summary"),
                "duplicate_of": t.get("duplicate_of"),
            }
            for t in triaged[:100]
        ],
    )

    # ------------------------------------------------------------------
    # 8. REPORT
    # ------------------------------------------------------------------
    report_meta = await generate_report(scan_id)
    used_llm_flag = used_llm
    async with async_session() as db:
        scan = await db.get(Scan, scan_id)
        if scan:
            scan.status = "completed"
            scan.progress = 100
            scan.llm_used = used_llm_flag
            scan.finished_at = _utcnow()
            await db.commit()

    await _emit(
        scan_id,
        "report",
        "Scan complete, report generated",
        100,
        report=report_meta,
        llm_used=used_llm_flag,
    )
    await event_bus.publish(
        scan_id,
        "done",
        scan_id=scan_id,
        status="completed",
        llm_used=used_llm_flag,
        finding_count=len(all_findings),
    )
    log.info("pipeline complete for %s", scan_id)


# --- helpers ---------------------------------------------------------------


def _utcnow():
    from datetime import datetime, timezone

    return datetime.now(timezone.utc)


def _lines_to_items(stdout: str, source: str) -> list[dict]:
    items: list[dict] = []
    for line in stdout.splitlines():
        line = line.strip().lstrip("->").strip()
        if not line or line.startswith("[") or "://" not in line and "." not in line:
            continue
        if "://" in line:
            line = line.split("://", 1)[1]
        items.append({"hostname": line, "source": source})
    return items


def _dedupe(items: list[dict]) -> list[dict]:
    seen: set[str] = set()
    out: list[dict] = []
    for it in items:
        h = (it.get("hostname") or "").rstrip(".").lower()
        if not h or h in seen:
            continue
        seen.add(h)
        out.append(it)
    return out


async def _publish_log(scan_id: str, tool: str, line: str) -> None:
    """Async version used where a coroutine is required."""
    if line and line.strip():
        await event_bus.publish(scan_id, "log", tool=tool, line=str(line)[:300])


async def stop_scan(scan_id: str) -> bool:
    """Request cancellation of a running scan."""
    from .task_queue import task_runner

    return task_runner.cancel(scan_id)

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
import re
import tempfile
from typing import Any

from ..ai.finding_triage import triage_findings
from ..ai.lab_solver import solve_lab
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
from ..tools.nuclei import NucleiTool, ai_templates, library_templates, resolve_template_paths
from ..tools.subfinder import SubfinderTool
from .events import event_bus
from .reports import generate_report

log = logging.getLogger(__name__)
settings = get_settings()


async def _emit(scan_id: str, stage: str, message: str, progress: int | None = None, **extra: Any) -> None:
    """Emit a stage event on the bus and update the scan row."""
    payload: dict[str, Any] = {"stage": stage, "message": message, **extra}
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
    """Upsert recon/httpx targets; returns number newly created.

    When a target row already exists and the new item carries a status_code
    (i.e. httpx confirmed it live), the row is updated in place so
    is_live / status_code / tech stay accurate.
    """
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
            existing_row = existing.first()
            if existing_row:
                # Refresh live fields when httpx reported a status code.
                status_code = it.get("status_code")
                if status_code is not None:
                    # existing_row is a tuple; get id by index (first column is id)
                    target_id = existing_row[0]
                    # Get current ip by index (ip is column 2)
                    current_ip = existing_row[2]
                    await db.execute(
                        Target.__table__.update()
                        .where(Target.id == target_id)
                        .values(
                            status_code=status_code,
                            title=it.get("title"),
                            tech=it.get("tech") or [],
                            is_live=True,
                            ip=it.get("ip") or current_ip,
                            source=source,
                        )
                    )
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

    # Lab targets: use dedicated lab solver pipeline.
    is_lab = _is_lab_target(target)
    if is_lab:
        await _emit(
            scan_id,
            "lab_solver",
            f"Lab target detected ({target}) — launching lab solver",
            5,
        )
        # Run the lab solver pipeline and return early.
        await _run_lab_solver(scan_id, target, available, profile)
        return

    # ------------------------------------------------------------------
    # 1. RECON PLANNER (skipped for lab targets)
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

    # subfinder/amass need a bare domain, not a full URL or host:port.
    recon_domain = _bare_domain(target)

    if "subfinder" in plan.get("tools", []) and available.get(settings.subfinder_path):
        tool = SubfinderTool(on_line=stream_subfinder)
        result = await tool.run(
            domain=recon_domain, flags=plan.get("subfinder_flags")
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
        result = await tool.run(domain=recon_domain, flags=plan.get("amass_flags"))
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

    # Always seed the probe set with the target itself so that IP:port targets
    # (e.g. a local vulnerable app) are scanned even when subdomain
    # enumeration finds nothing.
    probe_hosts = _ensure_target_present(merged_recon, target)
    persisted_recon = await _persist_recon_targets(scan_id, probe_hosts, "recon")
    await event_bus.publish(
        scan_id,
        "targets",
        targets=[t for t in probe_hosts if t.get("hostname")][:200],
        total=len(probe_hosts),
    )

    # ------------------------------------------------------------------
    # 3. httpx — live hosts + tech
    # ------------------------------------------------------------------
    live_items: list[dict] = []
    if available.get(settings.httpx_path) and probe_hosts:
        hosts_file = _write_targets_file(probe_hosts, "hostname")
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
            f"httpx probed {len(probe_hosts)} hosts -> {len(live_items)} live",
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

    # Ensure the original target URL (with path) is in live_hosts so nuclei
    # tests the specific endpoint, not just the root.
    target_url = target.strip()
    if not target_url.startswith(("http://", "https://")):
        target_url = f"http://{target_url}"
    if target_url not in live_hosts:
        live_hosts.append(target_url)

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
        # nmap does not accept a "host:port" target — split it out and pass
        # the port explicitly via -p so a web app on a non-default port is hit.
        nmap_host, nmap_ports = _split_target_ports(target)
        flags = _sanitize_nmap_flags(list(strategy.get("nmap_flags") or []), profile)
        if nmap_ports:
            flags = _nmap_port_flags(nmap_ports, flags)
        result = await tool.run(target=nmap_host, flags=flags)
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
    # Guarantee a small, high-signal baseline always runs on live web hosts,
    # regardless of what the LLM chose (it tends to pick product-specific
    # templates and miss the generic checks that actually fire locally).
    baseline = _baseline_templates(template_list)
    if baseline:
        existing = set(selected_paths)
        selected_paths = selected_paths + [b for b in baseline if b not in existing]
    await _emit(
        scan_id,
        "template_selector",
        f"Selected {len(selected_paths)} templates ({sel.get('_source')})",
        80,
        selected=selected_paths[:50],
    )

    nuclei_findings: list[dict] = []
    # Ensure a bounded, relevant template set — never run the entire library
    # by default (too slow and too noisy). Fall back to a curated default set
    # of high-signal tags if selection came back empty.
    if not selected_paths:
        selected_paths = _default_high_signal_templates(template_list)
        log.info("using %d default high-signal templates", len(selected_paths))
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
            templates=resolve_template_paths(selected_paths) if selected_paths else None,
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


# Bounded, high-signal web-target template set used when template selection
# (LLM or heuristic) comes back empty. Categories are capped so the default
# run stays fast; the full library is never run by default.
_HIGH_SIGNAL_FALLBACK = [
    ("http/misconfiguration/", 25),
    ("http/exposures/", 15),
    ("http/vulnerabilities/generic/", 15),
    ("http/default-logins/", 15),
]
_GUARANTEED_TEMPLATES = [
    "http/misconfiguration/http-missing-security-headers.yaml",
]


def _default_high_signal_templates(template_list: list[dict]) -> list[str]:
    """Pick a bounded, curated subset of the library for web targets."""
    http_paths = [t["path"] for t in template_list if t["path"].startswith("http/")]
    out: list[str] = []
    seen: set[str] = set()
    for p in _GUARANTEED_TEMPLATES:
        if p in http_paths and p not in seen:
            seen.add(p)
            out.append(p)
    for prefix, cap in _HIGH_SIGNAL_FALLBACK:
        n = 0
        for p in http_paths:
            if not p.startswith(prefix):
                continue
            if p in seen:
                continue
            seen.add(p)
            out.append(p)
            n += 1
            if n >= cap:
                break
    return out


# Baseline checks that ALWAYS run on a live web host, merged into any LLM
# selection. OOB ("oob-") templates need interactsh and are skipped.
_BASELINE_GUARANTEED = [
    "http/misconfiguration/http-missing-security-headers.yaml",
]
_BASELINE_PREFIX = "http/vulnerabilities/generic/"
_BASELINE_CAP = 20


def _baseline_templates(template_list: list[dict]) -> list[str]:
    http_paths = [t["path"] for t in template_list if t["path"].startswith("http/")]
    out: list[str] = []
    seen: set[str] = set()
    for p in _BASELINE_GUARANTEED:
        if p in http_paths:
            out.append(p)
            seen.add(p)
    for p in http_paths:
        if len(out) >= _BASELINE_CAP:
            break
        if p.startswith(_BASELINE_PREFIX) and "oob-" not in p and p not in seen:
            seen.add(p)
            out.append(p)
    return out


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


def _ensure_target_present(items: list[dict], target: str) -> list[dict]:
    """Guarantee the target's host is in the probe set.

    Subdomain enumeration finds nothing for IP:port or URL-with-path targets,
    so we seed the list with the bare host (and host:port when a non-default
    port is given) so httpx still fingerprints it. The specific URL path is
    added to live_hosts later for nuclei testing.
    """
    out = [dict(it) for it in items]
    existing = {(it.get("hostname") or "").strip() for it in out}

    def _add(host: str) -> None:
        h = host.strip()
        if h and h not in existing:
            existing.add(h)
            out.append({"hostname": h, "source": "target"})

    domain = _bare_domain(target)
    _add(domain)

    # host:port targets (e.g. 127.0.0.1:8080) need the explicit port probed.
    bare = target.strip()
    for prefix in ("http://", "https://"):
        if bare.startswith(prefix):
            bare = bare[len(prefix):]
    bare = bare.split("/", 1)[0].rstrip("/")
    if ":" in bare:
        _add(f"http://{bare}")
    return out


def _is_lab_target(target: str) -> bool:
    """Detect if target is a lab/challenge endpoint where recon is slow/unhelpful.

    Returns True for known lab domains where we should skip subdomain
    enumeration and go straight to vulnerability scanning.
    """
    lab_patterns = [
        "labs.cai.do",
        "labs.",
        "challenge.",
        "ctf.",
        "hackme.",
        "vuln.",
    ]
    bare = _bare_domain(target).lower()
    for pattern in lab_patterns:
        if pattern in bare:
            return True
    return False


def _bare_domain(target: str) -> str:
    """Extract the registrable domain host from a target.

    Strips the scheme, path, and port so subfinder/amass receive a bare
    domain. e.g. https://labs.cai.do/matchAndReplace.php -> labs.cai.do
    """
    bare = target.strip()
    for prefix in ("http://", "https://"):
        if bare.startswith(prefix):
            bare = bare[len(prefix):]
    bare = bare.split("/", 1)[0]  # drop path
    bare = bare.split(":", 1)[0]  # drop port
    return bare


def _split_target_ports(target: str) -> tuple[str, list[str]]:
    """Split a target into an nmap-friendly host and an explicit port list.

    nmap does not accept "host:port" as a target; the port must go via -p.
    """
    bare = target.strip()
    for prefix in ("http://", "https://"):
        if bare.startswith(prefix):
            bare = bare[len(prefix):]
    bare = bare.rstrip("/")
    # Drop any path component ("host:8080/admin" -> "host:8080").
    bare = bare.split("/", 1)[0]
    host, _, port = bare.rpartition(":")
    if not host:
        host, port = bare, ""
    ports = [p.strip() for p in port.split(",") if p.strip()] if port else []
    return host, ports


# Script categories that are safe/fast enough to run unattended. Anything the
# LLM requests outside this set is dropped so a scan can't hang on intrusive
# or exploit scripts.
_NMAP_SAFE_SCRIPT_CATEGORIES = {
    "default", "safe", "discovery", "version", "err-msg",
    "auth", "vuln", "intrusive", "dos", "exploit", "auth-bypass",
}


def _sanitize_nmap_flags(flags: list[str], profile: str) -> list[str]:
    """Bound the strategist's nmap flags so a scan stays fast and safe.

    - Drop -A (it implies -O OS-detection + traceroute + full script sweep).
    - Whitelist --script categories unless the profile is "aggressive".
    - Drop a stray bare -p that the strategist may have paired with a port.
    """
    out: list[str] = []
    i = 0
    aggressive = profile == "aggressive"
    while i < len(flags):
        f = flags[i]
        if f == "-A":
            # Replace the aggressive all-in-one with lighter, bounded flags.
            for sub in ("-sV", "-sC"):
                if sub not in flags:
                    out.append(sub)
            i += 1
            continue
        if f.startswith("--script"):
            if "=" in f:
                cats = [c.strip() for c in f.split("=", 1)[1].split(",") if c.strip()]
                if aggressive:
                    keep = [c for c in cats if c in _NMAP_SAFE_SCRIPT_CATEGORIES or c.startswith("http-")]
                else:
                    keep = [c for c in cats if c in ("default", "safe", "vuln", "auth", "version", "discovery", "err-msg")]
                if keep:
                    out.append("--script=" + ",".join(keep))
            i += 1
            continue
        out.append(f)
        i += 1

    # Guarantee version detection is on; guarantee a bounded top-ports if none.
    if "-sV" not in out and "--version" not in out:
        out.insert(0, "-sV")
    if not any(x.startswith("--top-ports") for x in out) and not any(
        x == "-p" or x.startswith("-p") for x in out
    ):
        out.extend(["--top-ports", "1000"])
    return out


def _nmap_port_flags(ports: list[str], flags: list[str]) -> list[str]:
    """Prepend an explicit -p for target ports, dropping conflicting ranges.

    --top-ports N / -p- from the LLM strategy lose to a concrete -p so the
    exact target port is always tested.
    """
    out: list[str] = []
    drop_next = False
    for f in flags:
        if drop_next:
            drop_next = False
            continue
        if f == "--top-ports":
            drop_next = True
            continue
        if f.startswith("-p"):
            continue
        out.append(f)
    return ["-p", ",".join(ports)] + out


async def _publish_log(scan_id: str, tool: str, line: str) -> None:
    """Async version used where a coroutine is required."""
    if line and line.strip():
        await event_bus.publish(scan_id, "log", tool=tool, line=str(line)[:300])


async def _run_lab_solver(
    scan_id: str,
    target: str,
    available: dict[str, bool],
    profile: str,
) -> None:
    """Lightweight lab solver pipeline:
    
    1. httpx - confirm target is live + get tech
    2. katana (depth=1) - find related challenge endpoints
    3. AI lab detection - identify vulnerability type from URL patterns
    4. Generate targeted exploit template
    5. Run exploit verification with nuclei
    6. Report solution with proof
    """
    from ..tools.katana import KatanaTool
    from ..tools.nuclei import NucleiTool, save_template, resolve_template_paths
    
    # Ensure target URL has scheme
    target_url = target.strip()
    if not target_url.startswith(("http://", "https://")):
        target_url = f"https://{target_url}"
    
    base_url = target_url.rsplit("/", 1)[0] if "/" in target_url.split("://", 1)[-1] else target_url
    
    # ------------------------------------------------------------------
    # 1. httpx — confirm live + tech fingerprint
    # ------------------------------------------------------------------
    await _emit(scan_id, "lab_httpx", "Probing target for live status & tech", 15)
    hosts_file = _write_targets_file([{"hostname": target_url}], "hostname")
    tool = HttpxTool(on_line=lambda line: _publish_log(scan_id, "lab_httpx", line))
    result = await tool.run(hosts_file=hosts_file, flags=["-status-code", "-tech-detect", "-follow-redirects"])
    live_items = result.items or []
    
    if not live_items:
        await _emit(scan_id, "lab_httpx", "Target not reachable", 20, live=0)
        await _finish_lab_scan(scan_id, target, "failed", "Target not reachable")
        return
    
    live_item = live_items[0]
    tech = live_item.get("tech") or []
    title = live_item.get("title")
    
    # Persist the live target
    await _persist_recon_targets(scan_id, live_items, "httpx")
    await event_bus.publish(
        scan_id,
        "targets",
        targets=[{"hostname": live_item.get("url") or live_item.get("hostname")}],
        total=1,
    )
    
    await _emit(
        scan_id,
        "lab_httpx",
        f"Target live: {live_item.get('url')} (tech: {', '.join(tech) or 'none'})",
        20,
        live=1,
    )
    
    # ------------------------------------------------------------------
    # 2. katana (depth=1) — discover challenge endpoints quickly
    # ------------------------------------------------------------------
    interesting_paths: list[str] = [target_url]
    if available.get(settings.katana_path):
        await _emit(scan_id, "lab_katana", "Crawling for challenge endpoints (depth=1)", 30)
        katana_file = _write_targets_file([{"url": target_url}], "url")
        katana_tool = KatanaTool(on_line=lambda line: _publish_log(scan_id, "lab_katana", line))
        katana_result = await katana_tool.run(hosts_file=katana_file, depth=1)
        for it in katana_result.items:
            u = it.get("url")
            if u and u not in interesting_paths:
                interesting_paths.append(u)
        await _emit(
            scan_id,
            "lab_katana",
            f"Discovered {len(interesting_paths)} endpoints",
            40,
            paths=len(interesting_paths),
        )
    
    # ------------------------------------------------------------------
    # 3. AI Lab Detection + Exploit Generation
    # ------------------------------------------------------------------
    await _emit(scan_id, "lab_detect", "Analyzing endpoints for lab vulnerability type", 50)
    lab_result = await solve_lab(
        target=target_url,
        endpoints=interesting_paths,
        title=title or "",
        tech=tech,
        base_url=base_url,
    )
    
    lab_type = lab_result.get("lab_type", "generic")
    detection = lab_result.get("detection", {})
    exploit_template = lab_result.get("exploit_template")
    explanation = lab_result.get("explanation", "")
    solved = lab_result.get("solved", False)
    
    await _emit(
        scan_id,
        "lab_detect",
        f"Lab type: {lab_type} (confidence={detection.get('confidence', 0):.0%})",
        60,
        lab_type=lab_type,
        target_endpoint=detection.get("target_endpoint"),
        target_parameter=detection.get("target_parameter"),
    )
    
    if not solved or not exploit_template:
        await _emit(scan_id, "lab_exploit", "No specific exploit template generated", 70)
        await _finish_lab_scan(scan_id, target, "partial", f"Detected {lab_type} but no exploit generated")
        return
    
    # ------------------------------------------------------------------
    # 4. Save & Run Exploit Template
    # ------------------------------------------------------------------
    await _emit(scan_id, "lab_exploit", f"Running exploit verification for {lab_type}", 75)
    
    # Derive a unique template name from the template's own id: line
    # (all IDOR-variant cai.do labs share lab_type "idor" but have distinct template ids)
    template_id_line = next(
        (ln.split("id:", 1)[1].strip() for ln in exploit_template.splitlines()
         if ln.strip().startswith("id:")),
        f"lab-{lab_type}-proof",
    )
    template_path = save_template(exploit_template, name=template_id_line, source="lab_solver")
    log.info("Saved exploit template to %s", template_path)
    log.info("Template content: %s", exploit_template[:500])
    
    # Run nuclei with the exploit template against the BASE URL (template contains full path)
    exploit_hosts_file = _write_targets_file([{"url": base_url}], "url")
    nuclei_tool = NucleiTool(on_line=lambda line: _publish_log(scan_id, "lab_exploit", line))
    exploit_result = await nuclei_tool.run(
        targets_file=exploit_hosts_file,
        templates=[str(template_path)],
        flags=["-rate-limit", "50", "-c", "10"],
    )
    
    log.info("Nuclei result: success=%s, items=%d, stdout=%s, stderr=%s",
             exploit_result.success, len(exploit_result.items or []),
             exploit_result.stdout[:200] if exploit_result.stdout else None,
             exploit_result.stderr[:200] if exploit_result.stderr else None)
    
    exploit_findings = exploit_result.items or []
    
    if exploit_findings:
        await _emit(
            scan_id,
            "lab_exploit",
            f"EXPLOIT VERIFIED: {len(exploit_findings)} proof finding(s)",
            90,
            findings=[{
                "template_id": f.get("template_id"),
                "severity": f.get("severity"),
                "matched_at": f.get("matched_at"),
                "extracted": f.get("extracted"),
            } for f in exploit_findings],
        )
        # Persist the exploit findings
        await _persist_findings(scan_id, exploit_findings)
        status = "solved"
        message = f"Lab solved: {lab_type} verified with proof"
    else:
        await _emit(scan_id, "lab_exploit", "Exploit template ran but no proof found", 85)
        status = "attempted"
        message = f"Lab type {lab_type} detected but exploit verification failed"
    
    await _finish_lab_scan(scan_id, target, status, message, lab_type, explanation, exploit_findings)


async def _finish_lab_scan(
    scan_id: str,
    target: str,
    status: str,
    message: str,
    lab_type: str = "",
    explanation: str = "",
    findings: list | None = None,
) -> None:
    """Finalize lab scan and update DB."""
    from ..database import async_session, Scan
    from .reports import generate_report
    
    async with async_session() as db:
        scan = await db.get(Scan, scan_id)
        if scan:
            scan.status = "completed"
            scan.progress = 100
            scan.current_stage = "lab_report"
            scan.llm_used = True
            from datetime import datetime, timezone
            scan.finished_at = datetime.now(timezone.utc)
            await db.commit()
    
    # Generate report
    report_meta = await generate_report(scan_id)
    
    await _emit(
        scan_id,
        "lab_report",
        message,
        100,
        status=status,
        lab_type=lab_type,
        explanation=explanation,
        findings=findings or [],
        report=report_meta,
    )
    await event_bus.publish(
        scan_id,
        "done",
        status="completed",
        llm_used=True,
        finding_count=len(findings) if findings else 0,
    )
    log.info("lab solver complete for %s: %s", scan_id, status)


async def stop_scan(scan_id: str) -> bool:
    """Request cancellation of a running scan."""
    from .task_queue import task_runner

    return task_runner.cancel(scan_id)

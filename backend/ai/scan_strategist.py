"""AI Scan Strategist.

Reviews recon results (live hosts, tech, ports) and decides the nmap
intensity, port ranges, and priority attack surfaces.
"""
from __future__ import annotations

import logging

from .client import LLMError, llm_client

log = logging.getLogger(__name__)

_PROMPT = """You are a vulnerability assessment expert reviewing recon results.

Target: {target}
Live hosts: {hosts}
Detected technologies: {tech_fingerprints}
Open ports (if known): {ports}

Decide the scanning strategy:
1. Nmap scan intensity (quick/full/vuln-scripts) and which port ranges
2. Whether to run authenticated scans
3. High-priority attack surfaces to focus on

Respond ONLY as JSON:
{{
  "nmap_profile": "full",
  "nmap_flags": ["-sV", "-sC", "-p-"],
  "priority_surfaces": ["login pages", "API endpoints", "file upload"],
  "run_authenticated": false,
  "rationale": "..."
}}
"""


def _heuristic(target: str, hosts: list, tech: list, ports: list, profile: str) -> dict:
    """Offline strategy based on tech/ports observed."""
    tech_lower = " ".join(t.lower() for t in tech)
    surfaces: list[str] = []
    if any(k in tech_lower for k in ("php", "asp", "jsp", "nginx", "apache", "iis")):
        surfaces.append("web application endpoints")
    if "api" in tech_lower:
        surfaces.append("API endpoints")
    if any(k in tech_lower for k in ("jquery", "react", "vue", "angular")):
        surfaces.append("client-side assets")

    if profile == "quick":
        nmap_flags = ["-sV", "--top-ports", "1000", "-T4"]
        nmap_profile = "quick"
    elif profile == "stealth":
        nmap_flags = ["-sS", "-T2", "--top-ports", "1000"]
        nmap_profile = "stealth"
    else:  # full / aggressive
        nmap_flags = ["-sV", "-sC", "-p-", "-T4"]
        nmap_profile = "full"

    # If web services are present, bias toward them.
    if ports:
        surfaces = surfaces or ["open network services"]
    surfaces = surfaces or ["host exposure", "open ports"]

    return {
        "nmap_profile": nmap_profile,
        "nmap_flags": nmap_flags,
        "priority_surfaces": surfaces[:5],
        "run_authenticated": False,
        "rationale": (
            f"Heuristic strategy for '{target}' ({profile}): {len(hosts)} live hosts, "
            f"tech={tech[:5]}, nmap profile={nmap_profile}."
        ),
    }


async def plan_scan(
    target: str,
    hosts: list,
    tech: list,
    ports: list,
    profile: str = "quick",
) -> dict:
    """Return the scan strategy dict (LLM with heuristic fallback)."""
    hosts_str = ", ".join(hosts[:50]) or "none"
    tech_str = ", ".join(tech[:50]) or "none"
    ports_str = ", ".join(str(p) for p in ports[:50]) or "unknown"
    prompt = _PROMPT.format(
        target=target,
        hosts=hosts_str,
        tech_fingerprints=tech_str,
        ports=ports_str,
    )
    try:
        data = await llm_client.complete_json(prompt, temperature=0.1, max_tokens=1500)
        if isinstance(data, dict):
            data.setdefault("nmap_profile", "full")
            data.setdefault("nmap_flags", ["-sV", "-sC", "-p-"])
            data.setdefault("priority_surfaces", [])
            data.setdefault("run_authenticated", False)
            data.setdefault("rationale", "")
            data["_source"] = "llm"
            return data
    except LLMError as exc:
        log.warning("scan strategist LLM failed (%s); using heuristic", exc)
    plan = _heuristic(target, hosts, tech, ports, profile)
    plan["_source"] = "heuristic"
    return plan

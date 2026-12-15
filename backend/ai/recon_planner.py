"""AI Recon Planner.

Decides which recon tools to run (subfinder/amass/katana) and with what
flags. Falls back to deterministic heuristics when the LLM is unavailable.
"""
from __future__ import annotations

import logging

from .client import LLMError, llm_client

log = logging.getLogger(__name__)

_PROMPT = """You are a senior penetration tester planning recon for a target.

Target: {target}
Scan profile: {profile}  # e.g. stealth / aggressive / quick

Based on the target, decide:
1. Which subdomains tools to run (subfinder, amass, or both) and with what wordlists/flags
2. Whether to run a web crawler (katana) and crawl depth
3. Any passive recon sources to prioritize (e.g. crt.sh, wayback)

Respond ONLY as JSON:
{{
  "tools": ["subfinder", "amass"],
  "subfinder_flags": ["-silent", "-recursive"],
  "amass_flags": ["-passive"],
  "run_katana": true,
  "katana_depth": 3,
  "rationale": "..."
}}
"""

_DEFAULT: dict = {
    "tools": ["subfinder", "amass"],
    "subfinder_flags": ["-silent", "-recursive"],
    "amass_flags": ["-passive"],
    "run_katana": False,
    "katana_depth": 3,
    "rationale": "Default recon: subfinder + passive amass. Katana deferred until live hosts are known.",
}


def _heuristic(target: str, profile: str) -> dict:
    """Deterministic recon plan that works offline."""
    plan = dict(_DEFAULT)
    plan["rationale"] = (
        f"Heuristic plan for '{target}' ({profile} profile): "
        "subfinder (passive, recursive) + amass passive; "
        "katana only after live hosts are confirmed by httpx."
    )
    if profile == "quick":
        plan["tools"] = ["subfinder"]
        plan["amass_flags"] = []
        plan["run_katana"] = False
    elif profile == "stealth":
        plan["tools"] = ["subfinder", "amass"]
        plan["amass_flags"] = ["-passive"]
        plan["run_katana"] = False
    elif profile == "aggressive":
        plan["tools"] = ["subfinder", "amass"]
        plan["subfinder_flags"] = ["-silent", "-recursive", "-all"]
        plan["amass_flags"] = []
        plan["run_katana"] = True
        plan["katana_depth"] = 5
    return plan


async def plan_recon(target: str, profile: str = "quick") -> dict:
    """Return the recon plan dict (LLM with heuristic fallback)."""
    prompt = _PROMPT.format(target=target, profile=profile)
    try:
        data = await llm_client.complete_json(prompt, temperature=0.1, max_tokens=1500)
        if isinstance(data, dict):
            # Normalise field names / defaults.
            data.setdefault("tools", _DEFAULT["tools"])
            data.setdefault("subfinder_flags", _DEFAULT["subfinder_flags"])
            data.setdefault("amass_flags", _DEFAULT["amass_flags"])
            data.setdefault("run_katana", _DEFAULT["run_katana"])
            data.setdefault("katana_depth", _DEFAULT["katana_depth"])
            data.setdefault("rationale", "")
            # Backfill an empty tools list so recon always runs at least one
            # tool (the LLM occasionally returns tools: []).
            if not data.get("tools"):
                data["tools"] = list(_DEFAULT["tools"])
            # Sanitize flags for quick/stealth profiles to avoid slow sources.
            if profile in ("quick", "stealth"):
                # Remove -all which enables all passive sources (very slow).
                data["subfinder_flags"] = [f for f in data["subfinder_flags"] if f != "-all"]
                # Force amass to passive-only in quick/stealth.
                data["amass_flags"] = [f for f in data["amass_flags"] if f != "-active"]
                data.setdefault("amass_flags", ["-passive"])
            data["_source"] = "llm"
            return data
    except LLMError as exc:
        log.warning("recon planner LLM failed (%s); using heuristic", exc)
    plan = _heuristic(target, profile)
    plan["_source"] = "heuristic"
    return plan

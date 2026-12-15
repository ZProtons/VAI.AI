"""AI Template Selector.

Picks the most relevant Nuclei templates from the local library based on the
detected technology stack. The LLM is shown a shortlist of *real, existing*
candidate paths and asked to choose/rank a subset; if it returns nothing valid
(the paths don't exist in the library) we fall back to the candidate shortlist
itself. A deterministic heuristic builds that shortlist, so the pipeline works
offline too.
"""
from __future__ import annotations

import logging

from .client import LLMError, llm_client

log = logging.getLogger(__name__)

# How many candidate paths to hand the LLM and how many to keep in the end.
_MAX_CANDIDATES = 150
_MAX_SELECTED = 60

_PROMPT = """You are a Nuclei expert choosing vulnerability templates.

Target technologies: {tech_stack}
Services detected: {services}
Interesting paths found: {paths}

Candidate Nuclei template paths that exist in the local library:
{candidates}

Select the most relevant templates for this target. Prioritize likelihood of
finding real vulnerabilities; drop templates irrelevant to the detected stack.
You may only choose paths from the candidate list above.

Respond ONLY as JSON:
{{
  "selected_templates": ["http/...", "http/..."],
  "rationale": "..."
}}
"""

# Tech keyword -> candidate template path prefixes (library-relative).
_TECH_PREFIXES: list[tuple[list[str], list[str]]] = [
    (["wordpress", "wp"], ["http/vulnerabilities/wordpress", "http/cves"]),
    (["joomla"], ["http/vulnerabilities/joomla", "http/cves"]),
    (["drupal"], ["http/vulnerabilities/drupal", "http/cves"]),
    (["apache", "httpd"], ["http/misconfiguration", "http/exposures/configs"]),
    (["nginx"], ["http/misconfiguration", "http/exposures/configs"]),
    (["iis"], ["http/misconfiguration", "http/exposures/configs"]),
    (["php"], ["http/vulnerabilities", "http/exposures/configs", "http/cves"]),
    (["jquery", "javascript"], ["http/exposures", "http/misconfiguration"]),
    (["react", "vue", "angular"], ["http/exposures", "http/misconfiguration"]),
    (["tomcat", "java", "spring"], ["http/vulnerabilities", "http/exposures/configs"]),
    (["python", "django", "flask"], ["http/exposures", "http/misconfiguration"]),
    (["node", "express", "python"], ["http/exposures", "http/misconfiguration"]),
]

# Baseline prefixes that are high-signal for any web target.
_DEFAULT_PREFIXES = [
    "http/misconfiguration",
    "http/exposures",
    "http/vulnerabilities/generic",
    "http/default-logins",
]


def _candidate_templates(template_list: list, tech: list, paths: list) -> list[str]:
    """Build a shortlist of real library paths relevant to the target."""
    tech_lower = " ".join(t.lower() for t in (tech or []))
    prefixes: list[str] = []
    for keywords, pfx in _TECH_PREFIXES:
        if any(k in tech_lower for k in keywords):
            for p in pfx:
                if p not in prefixes:
                    prefixes.append(p)
    for p in _DEFAULT_PREFIXES:
        if p not in prefixes:
            prefixes.append(p)

    selected: list[str] = []
    for pfx in prefixes:
        matched = [t["path"] for t in template_list if t["path"].startswith(pfx)]
        selected.extend(matched)
        if len(selected) >= _MAX_CANDIDATES:
            break
    return selected[:_MAX_CANDIDATES]


def available_categories(template_list: list) -> list[str]:
    """Top-level category names available in the library."""
    cats: set[str] = set()
    for t in template_list:
        parts = t["path"].split("/")
        if len(parts) >= 2:
            cats.add(parts[0])
    return sorted(cats)


async def select_templates(
    tech: list,
    services: list | None = None,
    paths: list | None = None,
    template_list: list | None = None,
) -> dict:
    """Return {selected_templates, rationale, _source} of *valid* paths."""
    template_list = template_list or []
    tech = tech or []
    services = services or []
    paths = paths or []

    candidates = _candidate_templates(template_list, tech, paths)
    valid = {c for c in candidates}

    if candidates:
        prompt = _PROMPT.format(
            tech_stack=", ".join(tech[:50]) or "none",
            services=", ".join(str(s) for s in services[:50]) or "none",
            paths=", ".join(paths[:50]) or "none",
            candidates="\n".join(candidates),
        )
        try:
            data = await llm_client.complete_json(prompt, temperature=0.1, max_tokens=2000)
            picked = data.get("selected_templates") or [] if isinstance(data, dict) else []
            if isinstance(picked, list):
                chosen = [p for p in picked if p in valid][:_MAX_SELECTED]
                if chosen:
                    return {
                        "selected_templates": chosen,
                        "rationale": (data.get("rationale") or "") if isinstance(data, dict) else "",
                        "_source": "llm",
                    }
                # LLM returned nothing valid — fall back to the candidate shortlist.
                log.info("LLM template selection invalid; using candidate shortlist")
        except LLMError as exc:
            log.warning("template selector LLM failed (%s); using candidates", exc)

    return {
        "selected_templates": candidates[:_MAX_SELECTED],
        "rationale": "Candidate shortlist (heuristic/LLM unavailable or empty).",
        "_source": "candidates" if candidates else "none",
    }

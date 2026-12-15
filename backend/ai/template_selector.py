"""AI Template Selector.

Picks the most relevant Nuclei templates from the local library based on the
detected technology stack. Falls back to tech-to-category heuristics.
"""
from __future__ import annotations

import logging
import re

from .client import LLMError, llm_client

log = logging.getLogger(__name__)

_PROMPT = """You are a Nuclei expert selecting vulnerability templates.

Target technologies: {tech_stack}
Services detected: {services}
Interesting paths found: {paths}
Available template categories: {template_list}

Select the most relevant Nuclei templates for this target.
Prioritize by likelihood of finding real vulnerabilities.
Avoid templates irrelevant to the detected stack.

Respond ONLY as JSON:
{{
  "selected_templates": [
    "cves/2024/CVE-2024-XXXX.yaml",
    "exposures/configs/...",
    "vulnerabilities/..."
  ],
  "excluded_categories": ["wordpress", "joomla"],
  "rationale": "..."
}}
"""

# Tech keyword -> candidate template categories/paths.
_TECH_CATEGORIES: list[tuple[list[str], list[str]]] = [
    (["wordpress", "wp"], ["wordpress", "cves"]),
    (["joomla"], ["joomla"]),
    (["drupal"], ["drupal"]),
    (["apache", "httpd"], ["technologies/apache", "exposures/configs"]),
    (["nginx"], ["technologies/nginx", "exposures/configs"]),
    (["iis"], ["technologies/iis", "exposures/configs"]),
    (["php"], ["vulnerabilities/other", "exposures/configs", "cves"]),
    (["jquery"], ["exposures", "vulnerabilities"]),
    (["react", "vue", "angular"], ["exposures", "misconfiguration"]),
    (["tomcat", "java", "spring"], ["vulnerabilities", "exposures/configs"]),
    (["python", "django", "flask"], ["exposures", "vulnerabilities"]),
    (["node", "express"], ["exposures", "vulnerabilities"]),
]

_DEFAULT_CATEGORIES = [
    "exposures/configs",
    "exposures/cves",
    "vulnerabilities",
    "misconfiguration",
    "technologies",
]


def _heuristic(tech: list, paths: list, template_list: list) -> dict:
    """Pick template categories by tech keywords; cap the count."""
    tech_lower = " ".join(t.lower() for t in tech)
    categories: list[str] = []
    for keywords, cats in _TECH_CATEGORIES:
        if any(k in tech_lower for k in keywords):
            for c in cats:
                if c not in categories:
                    categories.append(c)

    # Include generic categories as a baseline unless tech strongly suggests otherwise.
    for c in _DEFAULT_CATEGORIES:
        if c not in categories:
            categories.append(c)

    # Match category prefixes against the available library paths.
    selected: list[str] = []
    for cat in categories:
        matched = [t["path"] for t in template_list if t["path"].startswith(cat)]
        if matched:
            selected.append(matched[0])  # take a representative per category
    # Cap for reasonable runtime.
    selected = selected[:40]
    return {
        "selected_templates": selected,
        "excluded_categories": [],
        "rationale": (
            f"Heuristic selection based on tech [{', '.join(tech[:8]) or 'unknown'}]; "
            f"chose {len(selected)} representative templates."
        ),
    }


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
    """Return {selected_templates, excluded_categories, rationale}."""
    template_list = template_list or []
    tech = tech or []
    services = services or []
    paths = paths or []

    cats = available_categories(template_list)
    prompt = _PROMPT.format(
        tech_stack=", ".join(tech[:50]) or "none",
        services=", ".join(str(s) for s in services[:50]) or "none",
        paths=", ".join(paths[:50]) or "none",
        template_list=", ".join(cats[:100]) or "none",
    )
    try:
        data = await llm_client.complete_json(prompt, temperature=0.1, max_tokens=1500)
        if isinstance(data, dict):
            selected = data.get("selected_templates") or []
            if isinstance(selected, list):
                # Keep only paths that actually exist in the library.
                valid = {t["path"] for t in template_list}
                data["selected_templates"] = [s for s in selected if s in valid][:60]
                data.setdefault("excluded_categories", [])
                data.setdefault("rationale", "")
                data["_source"] = "llm"
                return data
    except LLMError as exc:
        log.warning("template selector LLM failed (%s); using heuristic", exc)
    plan = _heuristic(tech, paths, template_list)
    plan["_source"] = "heuristic"
    return plan

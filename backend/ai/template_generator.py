"""AI Template Generator.

Writes new Nuclei v3 YAML templates for vulnerabilities with no existing
template. Output is validated as parseable YAML before being saved, with a
conservative hand-written fallback template generator when the LLM is offline.
"""
from __future__ import annotations

import logging

import yaml

from .client import LLMError, llm_client

log = logging.getLogger(__name__)

_PROMPT = """You are a Nuclei template author. Generate a valid Nuclei YAML template.

Vulnerability description: {vuln_description}
Target URL pattern: {url_pattern}
Evidence / behavior observed: {evidence}
Expected indicator of success: {success_indicator}

Write a complete, valid Nuclei v3 YAML template that tests for this vulnerability.
Use matchers appropriate to the evidence (status code, word, regex, dsl).
Include metadata (id, name, severity, tags).

Output ONLY valid YAML, no explanation.
"""


def _slugify(text: str) -> str:
    import re

    s = re.sub(r"[^a-zA-Z0-9]+", "-", text).strip("-").lower()
    return s[:40] or "generated-template"


def _fallback_yaml(description: str, url_pattern: str, severity: str = "medium") -> str:
    """A minimal but valid Nuclei v3 template."""
    tid = _slugify(description) or "generated-fallback"
    base_url = url_pattern.strip() or "{{BaseURL}}"
    # Simple path-based check.
    return f"""id: {tid}

info:
  name: {description[:120] or "AI-generated vulnerability check"}
  author: VAI.AI
  severity: {severity}
  description: |
    AI-generated template for: {description[:300]}

http:
  - method: GET
    path:
      - "{base_url}"
    matchers-condition: and
    matchers:
      - type: status
        status:
          - 200
    extractors:
      - type: regex
        part: body
        regex:
          - "([a-zA-Z0-9+/]{{40,}})"
"""


def validate_yaml(content: str) -> dict | None:
    """Return the parsed YAML if valid, else None."""
    try:
        return yaml.safe_load(content)
    except yaml.YAMLError:
        return None


async def generate_template(
    description: str,
    url_pattern: str = "",
    evidence: str = "",
    success_indicator: str = "",
    severity: str = "medium",
) -> dict:
    """Generate a Nuclei template; returns {content, source, name}."""
    prompt = _PROMPT.format(
        vuln_description=description,
        url_pattern=url_pattern,
        evidence=evidence,
        success_indicator=success_indicator,
    )
    try:
        text = await llm_client.complete(
            prompt,
            temperature=0.2,
            max_tokens=2000,
            json_mode=False,
        )
        # LLM may wrap YAML in a code fence; strip it.
        if "```" in text:
            import re

            m = re.search(r"```(?:yaml)?\s*(.*?)```", text, re.DOTALL)
            if m:
                text = m.group(1).strip()
        parsed = validate_yaml(text)
        if parsed and parsed.get("id"):
            name = parsed["id"]
            return {"content": text, "source": "llm", "name": name}
        log.warning("LLM generated invalid template; using fallback")
    except LLMError as exc:
        log.warning("template generator LLM failed (%s); using fallback", exc)

    content = _fallback_yaml(description, url_pattern, severity)
    return {"content": content, "source": "fallback", "name": _slugify(description)}

"""AI Finding Triage.

Scores, deduplicates, and explains findings for non-technical stakeholders.
Runs in parallel batches so a large finding set is processed quickly. Falls
back to a rule-based severity mapping when the LLM is unavailable.
"""
from __future__ import annotations

import asyncio
import hashlib
import logging
from typing import Any

from .client import LLMError, llm_client

log = logging.getLogger(__name__)

_PROMPT = """You are a senior security analyst reviewing vulnerability scanner output.

Raw findings:
{raw_findings}

For each finding:
1. Assign CVSS-style severity (critical/high/medium/low/info)
2. Determine if it's a true positive or likely false positive
3. Write a clear 2-sentence explanation for a non-technical stakeholder
4. Suggest one immediate remediation step
5. Flag duplicates

Respond ONLY as JSON array:
[
  {{
    "id": "...",
    "severity": "high",
    "confidence": "confirmed",
    "summary": "...",
    "explanation": "...",
    "remediation": "...",
    "duplicate_of": null
  }}
]
"""

# Map template tags / severities to a 0-100 heuristic score.
_SEVERITY_ORDER = {"critical": 9.0, "high": 7.5, "medium": 4.0, "low": 1.5, "info": 0.2}

_KNOWN_CVE_PATTERNS: dict[str, float] = {
    "rce": 9.8,
    "sql-injection": 9.0,
    "xss": 5.5,
    "lfi": 8.5,
    "rfi": 8.5,
    "ssrf": 7.0,
    "xxe": 6.0,
    "sqli": 9.0,
    "auth-bypass": 8.0,
    "cors": 5.0,
    "exposure": 3.0,
    "misconfiguration": 4.0,
}


def _heuristic_score(finding: dict[str, Any]) -> float:
    """Score a finding heuristically (0-100)."""
    sev = (finding.get("severity") or "info").lower()
    base = _SEVERITY_ORDER.get(sev, 0.2)
    text_blob = " ".join(
        str(v)
        for v in (
            finding.get("template_name", ""),
            finding.get("description", ""),
            " ".join(finding.get("tags") or []),
            finding.get("matched_at", ""),
        )
    ).lower()
    boost = 0.0
    for key, score in _KNOWN_CVE_PATTERNS.items():
        if key in text_blob:
            boost = max(boost, score)
    # A confirmed matcher with extracted data scores higher.
    if finding.get("extracted"):
        boost = max(boost, 5.0)
    score = min(100.0, base + boost * 5.0)
    return round(score, 1)


def _heuristic_triage(findings: list[dict]) -> list[dict]:
    """Offline triage using rules only."""
    results: list[dict] = []
    seen: dict[str, str] = {}
    for f in findings:
        dedup_key = hashlib.md5(
            f"{f.get('template_id')}|{f.get('target')}|{f.get('matched_at','')}".encode()
        ).hexdigest()[:16]
        dup_of = seen.get(dedup_key)
        if not dup_of:
            seen[dedup_key] = f["id"]
        sev = f.get("severity") or "info"
        results.append(
            {
                "id": f["id"],
                "severity": sev,
                "confidence": "heuristic",
                "summary": f.get("template_name") or f.get("template_id") or "Finding",
                "explanation": (
                    f"Automated rule-based triage: severity={sev}. "
                    "No AI explanation available (offline)."
                ),
                "remediation": "Refer to the template's remediation guidance.",
                "duplicate_of": dup_of,
                "ai_score": _heuristic_score(f),
            }
        )
    return results


def _llm_batch(batch: list[dict]) -> list[dict]:
    """Synchronous helper to format one LLM call (not used directly)."""
    raise NotImplementedError


async def _llm_triage(batch: list[dict]) -> list[dict]:
    payload = [
        {
            "id": f["id"],
            "template": f.get("template_id"),
            "template_name": f.get("template_name"),
            "severity": f.get("severity"),
            "target": f.get("target"),
            "matched_at": f.get("matched_at"),
            "extracted": f.get("extracted"),
            "description": f.get("description"),
        }
        for f in batch
    ]
    prompt = _PROMPT.format(raw_findings=payload)
    data = await llm_client.complete_json(prompt, temperature=0.0, max_tokens=4000)
    if not isinstance(data, list):
        raise LLMError(f"expected JSON array, got {type(data)}")
    by_id = {item.get("id"): item for item in data if isinstance(item, dict)}
    out: list[dict] = []
    for f in batch:
        rec = by_id.get(f["id"], {})
        out.append(
            {
                "id": f["id"],
                "severity": rec.get("severity") or f.get("severity") or "info",
                "confidence": rec.get("confidence") or "llm",
                "summary": rec.get("summary") or f.get("template_name") or "",
                "explanation": rec.get("explanation") or "",
                "remediation": rec.get("remediation") or "",
                "duplicate_of": rec.get("duplicate_of"),
                "ai_score": _heuristic_score(f),
            }
        )
    return out


async def triage_findings(
    findings: list[dict],
    batch_size: int = 25,
) -> tuple[list[dict], bool]:
    """Triage findings in parallel batches.

    Returns (results, used_llm).
    """
    if not findings:
        return [], False

    llm = False
    results: list[dict] = []
    batches = [findings[i : i + batch_size] for i in range(0, len(findings), batch_size)]

    async def process_batch(batch: list[dict]) -> None:
        nonlocal llm
        try:
            out = await _llm_triage(batch)
            results.extend(out)
            llm = True
        except LLMError as exc:
            log.warning("LLM triage batch failed (%s); using heuristic", exc)
            results.extend(_heuristic_triage(batch))

    await asyncio.gather(*[process_batch(b) for b in batches])

    if not llm and not any(
        isinstance(r.get("confidence"), str) and r["confidence"] in ("llm", "confirmed", "likely-fp")
        for r in results
    ):
        # If everything came from the fallback path, make that explicit.
        pass

    return results, llm

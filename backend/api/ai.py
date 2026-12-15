"""AI endpoints: explain a finding, generate a template on demand."""
from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter
from pydantic import BaseModel, Field

from ..ai.client import LLMError, llm_client
from ..ai.template_generator import generate_template

log = logging.getLogger(__name__)
router = APIRouter(prefix="/api/ai", tags=["ai"])

_EXPLAIN_PROMPT = """You are a security analyst. Explain this finding to a non-technical stakeholder.

Severity: {severity}
Template: {template}
Target: {target}
Evidence: {evidence}

Write a clear 2-3 sentence explanation of what this means in business terms
and one concrete remediation step.

Respond ONLY as JSON:
{{"explanation": "...", "remediation": "..."}}
"""


class ExplainRequest(BaseModel):
    severity: str = "info"
    template: str = ""
    target: str = ""
    evidence: str = ""


class ExplainResponse(BaseModel):
    explanation: str
    remediation: str
    source: str


@router.post("/explain", response_model=ExplainResponse)
async def explain(req: ExplainRequest) -> ExplainResponse:
    """Explain a single finding for a stakeholder (LLM with fallback)."""
    prompt = _EXPLAIN_PROMPT.format(
        severity=req.severity,
        template=req.template,
        target=req.target,
        evidence=req.evidence[:2000],
    )
    try:
        data = await llm_client.complete_json(prompt, temperature=0.1, max_tokens=800)
        if isinstance(data, dict):
            return ExplainResponse(
                explanation=data.get("explanation", ""),
                remediation=data.get("remediation", ""),
                source="llm",
            )
    except LLMError as exc:
        log.warning("explain LLM failed: %s", exc)
    # Fallback: generic but honest.
    return ExplainResponse(
        explanation=f"Severity {req.severity} finding on {req.target or 'the target'} from template {req.template or 'unknown'}. AI explanation unavailable (offline).",
        remediation="Refer to the template's remediation guidance.",
        source="fallback",
    )


class GenerateTemplateRequest(BaseModel):
    description: str = Field(..., min_length=3)
    url_pattern: str = ""
    severity: str = "medium"


class GenerateTemplateResponse(BaseModel):
    content: str
    name: str
    source: str
    path: str | None = None


@router.post("/generate-template", response_model=GenerateTemplateResponse)
async def gen_template(req: GenerateTemplateRequest) -> GenerateTemplateResponse:
    """Generate a Nuclei template on demand."""
    from ..tools.nuclei import save_template

    result: dict[str, Any] = await generate_template(
        description=req.description,
        url_pattern=req.url_pattern,
        severity=req.severity,
    )
    path = save_template(result["content"], name=result["name"], source="ai_generated")
    return GenerateTemplateResponse(
        content=result["content"],
        name=result["name"],
        source=result["source"],
        path=str(path),
    )

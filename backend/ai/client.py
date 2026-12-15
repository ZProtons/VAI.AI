"""Async LLM client for the freellmapi (OpenAI-compatible) endpoint.

Provides JSON-mode completions with retry + repair, and a graceful
offline fallback: if no API key is configured, the endpoint is
unreachable, or the model fails to return parseable JSON, callers can
fall back to deterministic heuristics implemented per-module.
"""
from __future__ import annotations

import asyncio
import json
import logging
import re
from typing import Any

import httpx

from ..config import get_settings

log = logging.getLogger(__name__)

_settings = get_settings()


class LLMError(Exception):
    """Raised when the LLM cannot produce a usable response."""


def _json_from_text(text: str) -> Any | None:
    """Extract JSON from a model response, tolerating code fences / prose."""
    text = text.strip()
    # Strip markdown code fences.
    fenced = re.search(r"```(?:json)?\s*(.*?)```", text, re.DOTALL)
    if fenced:
        text = fenced.group(1).strip()
    # Try direct parse.
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    # Try to locate the first balanced JSON object or array.
    for opener, closer in (("{", "}"), ("[", "]")):
        start = text.find(opener)
        if start == -1:
            continue
        end = text.rfind(closer)
        if end > start:
            candidate = text[start : end + 1]
            try:
                return json.loads(candidate)
            except json.JSONDecodeError:
                continue
    return None


class LLMClient:
    """Minimal async client for an OpenAI-compatible chat completions API."""

    def __init__(self) -> None:
        self.base_url = _settings.llm_base_url.rstrip("/")
        self.api_key = _settings.llm_api_key
        self.model = _settings.llm_model
        self.timeout = _settings.llm_timeout_seconds
        self.max_retries = _settings.llm_max_retries

    @property
    def enabled(self) -> bool:
        return bool(self.api_key) and not _settings.llm_offline

    async def complete(
        self,
        prompt: str,
        system: str | None = None,
        model: str | None = None,
        temperature: float = 0.1,
        max_tokens: int = 2000,
        json_mode: bool = True,
    ) -> str:
        """Return the assistant text for a chat completion."""
        if not self.enabled:
            raise LLMError("LLM not enabled (no API key or offline mode)")

        messages: list[dict[str, str]] = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})

        body: dict[str, Any] = {
            "model": model or self.model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        if json_mode:
            body["response_format"] = {"type": "json_object"}

        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }

        last_exc: Exception | None = None
        for attempt in range(self.max_retries + 1):
            try:
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    resp = await client.post(
                        f"{self.base_url}/chat/completions",
                        json=body,
                        headers=headers,
                    )
                if resp.status_code != 200:
                    raise LLMError(f"LLM HTTP {resp.status_code}: {resp.text[:200]}")
                data = resp.json()
                content = data["choices"][0]["message"]["content"]
                if not content:
                    raise LLMError("LLM returned empty content")
                return content
            except (httpx.HTTPError, LLMError, KeyError, IndexError) as exc:
                last_exc = exc
                detail = str(exc) or repr(exc)
                log.warning("LLM attempt %s failed (%s): %s", attempt + 1, type(exc).__name__, detail)
                await asyncio.sleep(1.0 * (attempt + 1))

        raise LLMError(f"LLM request failed after retries: {last_exc}")

    async def complete_json(
        self,
        prompt: str,
        system: str | None = None,
        model: str | None = None,
        temperature: float = 0.1,
        max_tokens: int = 2000,
    ) -> Any:
        """Return parsed JSON from the model, or raise LLMError."""
        text = await self.complete(
            prompt=prompt,
            system=system,
            model=model,
            temperature=temperature,
            max_tokens=max_tokens,
            json_mode=True,
        )
        parsed = _json_from_text(text)
        if parsed is None:
            raise LLMError(f"Could not parse JSON from LLM response: {text[:300]}")
        return parsed


# Singleton client.
llm_client = LLMClient()

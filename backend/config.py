"""Application settings loaded from environment variables / .env file."""
from __future__ import annotations

import os
import shutil
import subprocess
from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import model_validator

# Repository root (parent of backend/)
ROOT_DIR = Path(__file__).resolve().parent.parent


def _version_probe_ok(candidate: str) -> bool:
    """Return True if the candidate binary answers `-version` with rc=0.

    This is what separates the real security tools from namesake binaries
    (e.g. the pip-installed Python `httpx` HTTP client, which has no
    `-version`/`-l` CLI flags).
    """
    try:
        proc = subprocess.run(
            [candidate, "-version"],
            capture_output=True,
            timeout=15,
        )
        return proc.returncode == 0
    except Exception:  # noqa: BLE001
        return False


def resolve_tool(name: str, override: str = "") -> str:
    """Pick the best binary for a security tool.

    Order: an explicit env/.env override -> known install locations
    (~/go/bin etc.) -> PATH. Each candidate is probed with `-version` so a
    namesake binary earlier on PATH can never shadow the real tool.
    """
    override = (override or "").strip()
    home = Path(os.path.expanduser("~"))

    if override and override != name:
        # User explicitly configured a path or alias — respect it.
        expanded = Path(os.path.expanduser(override))
        if expanded.is_file() and os.access(expanded, os.X_OK):
            return str(expanded)
        found = shutil.which(override)
        if found:
            return found
        return override

    candidates: list[str] = []
    for d in ("go/bin", "bin", ".local/bin"):
        c = home / d / name
        if c.is_file():
            candidates.append(str(c))
    on_path = shutil.which(name)
    if on_path:
        candidates.append(on_path)

    for c in candidates:
        if _version_probe_ok(c):
            return c
    # Graceful degradation: keep the old behaviour (PATH or bare name).
    return on_path or name


class Settings(BaseSettings):
    """Runtime configuration for the scanner backend.

    Values are read from environment variables or a .env file at the repo root.
    """

    model_config = SettingsConfigDict(
        env_file=str(ROOT_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # --- General ---
    app_name: str = "VAI.AI — AI Vulnerability Scanner"
    debug: bool = False
    host: str = "0.0.0.0"
    port: int = 8000

    # --- Database ---
    # SQLite by default; switch to a PostgreSQL URL for production.
    database_url: str = f"sqlite+aiosqlite:///{ROOT_DIR / 'vai.db'}"

    # --- AI / LLM ---
    # OpenAI-compatible endpoint. Defaults to the local freellmapi proxy.
    llm_base_url: str = "http://localhost:3001/v1"
    llm_api_key: str = ""
    # "auto" routes to the fastest available model on this endpoint.
    llm_model: str = "auto"
    # Model used for lightweight JSON-only decisions (falls back to llm_model).
    llm_fast_model: str = "auto"
    # Bounded so the pipeline always falls back to heuristics if the LLM hangs.
    llm_timeout_seconds: float = 45.0
    llm_max_retries: int = 1
    # When True, never call the LLM; use the deterministic heuristic fallback.
    llm_offline: bool = False

    # --- External tool paths ---
    subfinder_path: str = "subfinder"
    amass_path: str = "amass"
    httpx_path: str = "httpx"
    katana_path: str = "katana"
    nmap_path: str = "nmap"
    nuclei_path: str = "nuclei"

    # --- Tool runtime limits ---
    tool_timeout_seconds: int = 900  # 15 min default per tool
    max_concurrent_tools: int = 3

    # --- Nuclei templates ---
    nuclei_templates_dir: str = str(ROOT_DIR / "nuclei_templates")
    nuclei_ai_generated_dir: str = str(ROOT_DIR / "nuclei_templates" / "ai_generated")
    nuclei_custom_dir: str = str(ROOT_DIR / "nuclei_templates" / "custom")

    # --- Reports ---
    reports_dir: str = str(ROOT_DIR / "reports")

    # --- CORS ---
    # Comma-separated string in .env; parsed by the property below.
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    @property
    def cors_origins_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @model_validator(mode="after")
    def _resolve_tool_binaries(self) -> "Settings":
        """Resolve each tool to the real security binary (see resolve_tool)."""
        self.subfinder_path = resolve_tool("subfinder", self.subfinder_path)
        self.amass_path = resolve_tool("amass", self.amass_path)
        self.httpx_path = resolve_tool("httpx", self.httpx_path)
        self.katana_path = resolve_tool("katana", self.katana_path)
        self.nmap_path = resolve_tool("nmap", self.nmap_path)
        self.nuclei_path = resolve_tool("nuclei", self.nuclei_path)
        return self

    @property
    def ai_generated_dir(self) -> Path:
        return Path(self.nuclei_ai_generated_dir)

    @property
    def custom_dir(self) -> Path:
        return Path(self.nuclei_custom_dir)

    @property
    def reports_path(self) -> Path:
        return Path(self.reports_dir)


@lru_cache
def get_settings() -> Settings:
    """Return a cached Settings instance."""
    return Settings()

"""Application settings loaded from environment variables / .env file."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

# Repository root (parent of backend/)
ROOT_DIR = Path(__file__).resolve().parent.parent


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
    llm_model: str = "glm-5.3-flash"
    # Model used for lightweight JSON-only decisions (falls back to llm_model).
    llm_fast_model: str = "glm-5.3-flash"
    llm_timeout_seconds: float = 120.0
    llm_max_retries: int = 2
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

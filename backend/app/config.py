"""Configuration settings for SOVEREIGN-ID backend."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic_settings import BaseSettings, SettingsConfigDict

# Resolve repository root regardless of current working directory
BACKEND_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = BACKEND_DIR.parent


class Settings(BaseSettings):
    """Application settings loaded from environment variables or .env file."""

    model_config = SettingsConfigDict(
        env_file=(str(REPO_ROOT / ".env"), str(BACKEND_DIR / ".env")),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "SOVEREIGN-ID PoC/MVP API"
    app_version: str = "1.0.0-poc"

    # Database (SQLite local dev default; supports PostgreSQL / Supabase via DATABASE_URL)
    database_url: str = f"sqlite:///{(BACKEND_DIR / 'sovereign_id.db').as_posix()}"

    # Explicit Sandbox Simulation Badges (Rule 2)
    psre_mode: str = "LOCAL_PSRE_SIMULATION"
    tsa_mode: str = "LOCAL_TSA_SIMULATION"

    # Local PKI certificate paths (Fase 0: psre_root_ca, trusted_camera, ai_provider, local_tsa)
    certs_dir: str = str(REPO_ROOT / "certs")
    root_ca_cert: str = str(REPO_ROOT / "certs" / "psre_root_ca.crt")
    root_ca_key: str = str(REPO_ROOT / "certs" / "psre_root_ca.key")
    device_cert: str = str(REPO_ROOT / "certs" / "trusted_camera.crt")
    device_key: str = str(REPO_ROOT / "certs" / "trusted_camera.key")
    device_chain: str = str(REPO_ROOT / "certs" / "trusted_camera_chain.pem")
    ai_provider_cert: str = str(REPO_ROOT / "certs" / "ai_provider.crt")
    ai_provider_key: str = str(REPO_ROOT / "certs" / "ai_provider.key")
    ai_provider_chain: str = str(REPO_ROOT / "certs" / "ai_provider_chain.pem")
    tsa_cert: str = str(REPO_ROOT / "certs" / "local_tsa.crt")
    tsa_key: str = str(REPO_ROOT / "certs" / "local_tsa.key")

    # Samples directory
    samples_dir: str = str(REPO_ROOT / "samples")

    # Watermark & Signal Forensics thresholds (Section 5)
    trustmark_model_type: str = "Q"
    watermark_payload_bits: int = 100
    forensic_red_threshold: float = 0.75
    forensic_green_max_threshold: float = 0.50
    phash_hamming_threshold: int = 5

    # Consent token expiration
    consent_token_ttl_minutes: int = 30

    # CORS origins
    allowed_origins: str = "http://localhost:3000,http://127.0.0.1:3000"

    def resolve_path(self, raw_path: str) -> Path:
        """Resolve relative paths against BACKEND_DIR, supporting both repo root and backend cwd."""
        p = Path(raw_path)
        if p.is_absolute():
            return p
        candidate_backend = (BACKEND_DIR / p).resolve()
        if candidate_backend.exists():
            return candidate_backend
        candidate_root = (REPO_ROOT / p).resolve()
        if candidate_root.exists():
            return candidate_root
        return candidate_backend

    @property
    def resolved_database_url(self) -> str:
        """Resolve relative SQLite paths consistently against BACKEND_DIR regardless of CWD."""
        url = self.database_url
        if url.startswith("sqlite:///") and not url.startswith("sqlite:///:memory:"):
            raw_db_path = url[len("sqlite:///") :]
            p = Path(raw_db_path)
            if not p.is_absolute():
                resolved = (BACKEND_DIR / p).resolve()
                return f"sqlite:///{resolved.as_posix()}"
        return url

    @property
    def cors_origins(self) -> List[str]:
        return [o.strip() for o in self.allowed_origins.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()

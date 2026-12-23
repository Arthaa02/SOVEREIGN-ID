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

    # Database (SQLite local dev default; supports PostgreSQL / Neon / Supabase via DATABASE_URL or POSTGRES_URL)
    database_url: str = ""
    postgres_url: str = ""
    database_url_pooled: str = ""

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

    # Watermark & Signal/Neural Forensics thresholds (Section 5)
    trustmark_model_type: str = "Q"
    watermark_payload_bits: int = 100
    forensic_red_threshold: float = 0.75
    forensic_green_max_threshold: float = 0.50
    phash_hamming_threshold: int = 5
    forensics_onnx_model_path: str = ""

    # Consent token expiration
    consent_token_ttl_minutes: int = 30

    # CORS origins (Vercel deployment URLs are also included automatically if present)
    allowed_origins: str = "http://localhost:3000,http://127.0.0.1:3000"
    vercel_url: str = ""
    vercel_project_production_url: str = ""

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
        """Resolve PostgreSQL URLs (Neon/Supabase/Vercel Marketplace) or relative SQLite paths."""
        raw = (
            self.database_url.strip()
            or self.database_url_pooled.strip()
            or self.postgres_url.strip()
            or f"sqlite:///{(BACKEND_DIR / 'sovereign_id.db').as_posix()}"
        )
        # Normalize standard PostgreSQL URI schemes for SQLAlchemy 2.0 + psycopg v3
        if raw.startswith("postgres://"):
            return "postgresql+psycopg://" + raw[len("postgres://") :]
        if raw.startswith("postgresql://"):
            return "postgresql+psycopg://" + raw[len("postgresql://") :]
        if raw.startswith("postgresql+psycopg2://"):
            return "postgresql+psycopg://" + raw[len("postgresql+psycopg2://") :]

        if raw.startswith("sqlite:///") and not raw.startswith("sqlite:///:memory:"):
            raw_db_path = raw[len("sqlite:///") :]
            p = Path(raw_db_path)
            if not p.is_absolute():
                resolved = (BACKEND_DIR / p).resolve()
                return f"sqlite:///{resolved.as_posix()}"
        return raw

    @property
    def database_dialect(self) -> str:
        """Return safe database dialect label ('postgresql' or 'sqlite') without exposing credentials."""
        return "postgresql" if self.resolved_database_url.startswith("postgresql") else "sqlite"

    @property
    def cors_origins(self) -> List[str]:
        origins = [o.strip() for o in self.allowed_origins.split(",") if o.strip()]
        for host in (self.vercel_url.strip(), self.vercel_project_production_url.strip()):
            if host:
                origin = host if host.startswith("http") else f"https://{host}"
                if origin not in origins:
                    origins.append(origin)
        return origins


@lru_cache
def get_settings() -> Settings:
    return Settings()

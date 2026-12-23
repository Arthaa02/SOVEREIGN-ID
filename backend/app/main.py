"""SOVEREIGN-ID FastAPI Application Entrypoint."""
from __future__ import annotations

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.config import get_settings
from app.db.database import init_db
from app.db.seed import seed_soft_binding_registry
from app.routers import provider, pse, saman, vault


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncGenerator[None, None]:
    init_db()
    seed_soft_binding_registry()
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description=(
            "SOVEREIGN-ID PoC/MVP: Sovereign Biometric Vault (ISO/IEC 24745:2022 BCH + Schnorr ZKP), "
            "Mandatory Dual-Binding C2PA + TrustMark Watermarking, and SAMAN 2.0 Constitutional Audit Engine "
            "(Putusan MK No. 311/PUU-XXIV/2026)."
        ),
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_origin_regex=r"^https://.*\.vercel\.app$",
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
        expose_headers=[
            "X-Sovereign-Manifest-Id",
            "X-Sovereign-Trained-AI",
            "X-Sovereign-CAWG-Valid",
            "X-Sovereign-Watermark-Alg",
            "X-Sovereign-Watermark-Value",
            "X-Sovereign-TSA-Timestamp",
        ],
    )

    app.include_router(vault.router)
    app.include_router(provider.router)
    app.include_router(pse.router)
    app.include_router(saman.router)

    @app.get("/api/health", tags=["System"])
    def health_check() -> dict[str, object]:
        return {
            "status": "ok",
            "service": settings.app_name,
            "version": settings.app_version,
            "database_backend": settings.database_dialect,
            "sandbox_badges": {
                "psre_mode": settings.psre_mode,
                "tsa_mode": settings.tsa_mode,
            },
            "modalities": {
                "phase1_active": ["image/jpeg", "image/png", "image/webp"],
                "phase2_adapters_ready": ["audio (AudioSealAdapter)", "video (VideoSealAdapter)"],
            },
            "strict_status_enum": ["GREEN", "YELLOW", "RED"],
        }

    return app


app = create_app()

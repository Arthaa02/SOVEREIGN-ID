"""Pillar 2 Router: Trusted Capture Device, Generative AI Provider, and Soft-Binding Resolution API.

Endpoints:
- POST /api/provider/sign-organic
- POST /api/provider/sign-ai
- POST /api/matches/byContent
- GET  /api/registry/manifests/{manifest_id}
"""
from __future__ import annotations

import asyncio

from fastapi import APIRouter, Depends, File, Form, HTTPException, Response, UploadFile
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.database import get_db
from app.db.models import SoftBindingRegistry
from app.modules.c2pa_service import (
    detect_mime_type,
    resolve_soft_binding,
    sign_ai_dual_binding,
    sign_organic,
)
from app.schemas.contracts import SoftBindingMatchRequest, SoftBindingMatchResponse

router = APIRouter(tags=["C2PA Provider & Soft-Binding Registry"])


@router.post("/api/provider/sign-organic")
async def provider_sign_organic(
    file: UploadFile = File(...),
    consent_token_id: str | None = Form(default=None),
    db: Session = Depends(get_db),
) -> Response:
    """Simulate a trusted organic capture device signing an authentic photo with C2PA JUMBF (ES256)
    and optional `cawg.identity` v1.3 biometric consent assertion.
    """
    image_bytes = await file.read()
    if not image_bytes:
        raise HTTPException(status_code=400, detail="Berkas gambar kosong.")

    filename = file.filename or "organic_signed.jpg"
    token_clean = consent_token_id.strip() if consent_token_id and consent_token_id.strip() else None
    try:
        if token_clean:
            signed_bytes, meta = sign_organic(
                image_bytes=image_bytes,
                filename=filename,
                db=db,
                consent_token_id=token_clean,
            )
        else:
            signed_bytes, meta = await asyncio.to_thread(sign_organic, image_bytes, filename)
    except ValueError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Gagal menandatangani C2PA organik: {exc}") from exc

    mime = detect_mime_type(signed_bytes, filename)
    return Response(
        content=signed_bytes,
        media_type=mime,
        headers={
            "X-Sovereign-Manifest-Id": str(meta["manifest_id"]),
            "X-Sovereign-Trained-AI": "false",
            "X-Sovereign-CAWG-Valid": str(meta["cawg_identity_valid"]).lower(),
            "X-Sovereign-TSA-Timestamp": str(meta["tsa_timestamp"]),
            "Content-Disposition": f'attachment; filename="signed_{filename}"',
        },
    )


@router.post("/api/provider/sign-ai")
async def provider_sign_ai(
    file: UploadFile = File(...),
    consent_token_id: str | None = Form(default=None),
    embed_watermark: bool = Form(default=True),
    db: Session = Depends(get_db),
) -> Response:
    """Simulate a generative AI provider enforcing Mandatory Dual-Binding (C2PA + TrustMark) & Consent Gate."""
    image_bytes = await file.read()
    if not image_bytes:
        raise HTTPException(status_code=400, detail="Berkas gambar kosong.")

    filename = file.filename or "ai_signed.jpg"
    token_clean = consent_token_id.strip() if consent_token_id and consent_token_id.strip() else None

    try:
        # Note: DB session runs in same thread; TrustMark+C2PA executes cleanly
        signed_bytes, meta = sign_ai_dual_binding(
            image_bytes=image_bytes,
            filename=filename,
            db=db,
            consent_token_id=token_clean,
            embed_watermark=embed_watermark,
        )
    except ValueError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Gagal menandatangani C2PA AI: {exc}") from exc

    mime = detect_mime_type(signed_bytes, filename)
    return Response(
        content=signed_bytes,
        media_type=mime,
        headers={
            "X-Sovereign-Manifest-Id": str(meta["manifest_id"]),
            "X-Sovereign-Trained-AI": "true",
            "X-Sovereign-CAWG-Valid": str(meta["cawg_identity_valid"]).lower(),
            "X-Sovereign-Watermark-Alg": str(meta["watermark_alg"] or ""),
            "X-Sovereign-Watermark-Value": str(meta["watermark_value"] or ""),
            "X-Sovereign-TSA-Timestamp": str(meta["tsa_timestamp"]),
            "Content-Disposition": f'attachment; filename="ai_signed_{filename}"',
        },
    )


@router.post("/api/matches/byContent", response_model=SoftBindingMatchResponse)
def matches_by_content(
    payload: SoftBindingMatchRequest,
    db: Session = Depends(get_db),
) -> SoftBindingMatchResponse:
    """C2PA Soft-Binding Resolution API (SPEC Section 4.B) to recover stripped JUMBF manifests."""
    return resolve_soft_binding(db=db, alg=payload.alg, hint_value=payload.hintValue)


@router.get("/api/registry/manifests/{manifest_id:path}")
def get_registered_manifest(manifest_id: str, db: Session = Depends(get_db)) -> dict:
    """Retrieve a full registered C2PA manifest from the National Soft-Binding Registry."""
    row = db.execute(
        select(SoftBindingRegistry).where(SoftBindingRegistry.manifest_id == manifest_id)
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail=f"Manifes tidak ditemukan: {manifest_id}")
    return {
        "manifestId": row.manifest_id,
        "alg": row.alg,
        "watermarkValue": row.watermark_value,
        "contentSha256": row.content_sha256,
        "perceptualHash": row.perceptual_hash,
        "manifest": row.manifest_json,
        "createdAt": row.created_at.isoformat(),
    }

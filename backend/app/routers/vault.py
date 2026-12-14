"""Pillar 1 Router: Sovereign Biometric Vault (ISO/IEC 24745:2022).

Endpoints:
- POST /api/vault/enroll
- POST /api/vault/consent-token
- POST /api/vault/revoke/{did}
- GET  /api/vault/identities
- GET  /api/vault/tokens/{did}
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db.database import get_db
from app.db.models import ConsentToken, VaultIdentity
from app.modules.vault_zkp import (
    BiometricVerificationError,
    fuzzy_extractor_gen,
    fuzzy_extractor_rep_and_prove,
    verify_schnorr_zkp,
)
from app.schemas.contracts import (
    ConsentTokenResponse,
    RevokeDidResponse,
    SandboxBadges,
    VaultEnrollResponse,
    VaultIdentitySummary,
)

router = APIRouter(prefix="/api/vault", tags=["Sovereign Biometric Vault"])


@router.post("/enroll", response_model=VaultEnrollResponse, status_code=status.HTTP_201_CREATED)
async def enroll_identity(
    display_alias: str = Form(..., min_length=2, max_length=120),
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
) -> VaultEnrollResponse:
    """Enroll a citizen's biometric template locally in RAM via BCH Fuzzy Extractor Gen().

    ZERO raw photos or raw embeddings are stored on disk, database, or logs.
    """
    settings = get_settings()
    image_bytes = await file.read()
    if not image_bytes:
        raise HTTPException(status_code=400, detail="Berkas citra wajah kosong.")

    try:
        gen_result = await asyncio.to_thread(fuzzy_extractor_gen, image_bytes, display_alias.strip())
    except Exception as exc:
        raise HTTPException(status_code=422, detail=f"Gagal memproses citra wajah: {exc}") from exc
    finally:
        # Immediately release reference to raw image bytes
        del image_bytes

    identity = VaultIdentity(
        did=gen_result.did,
        display_alias=display_alias.strip(),
        public_key_pem=gen_result.public_key_pem,
        helper_string_b64=gen_result.helper_string_b64,
        biometric_commitment=gen_result.biometric_commitment,
        vc_json=gen_result.vc_json,
        revoked=False,
    )
    db.add(identity)
    db.commit()
    db.refresh(identity)

    return VaultEnrollResponse(
        id=identity.id,
        did=identity.did,
        display_alias=identity.display_alias,
        public_key_pem=identity.public_key_pem,
        helper_string_b64=identity.helper_string_b64,
        biometric_commitment=identity.biometric_commitment,
        vc_json=identity.vc_json,
        revoked=identity.revoked,
        created_at=identity.created_at,
        sandbox_badges=SandboxBadges(psre_mode=settings.psre_mode, tsa_mode=settings.tsa_mode),
    )


@router.post("/consent-token", response_model=ConsentTokenResponse, status_code=status.HTTP_201_CREATED)
async def issue_consent_token(
    did: str = Form(...),
    scope: str = Form("portrait_edit"),
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
) -> ConsentTokenResponse:
    """Verify live biometric via BCH Rep() in RAM and issue a one-time Schnorr ZKP consent token."""
    identity = db.execute(select(VaultIdentity).where(VaultIdentity.did == did)).scalar_one_or_none()
    if identity is None:
        raise HTTPException(status_code=404, detail=f"DID tidak ditemukan: {did}")
    if identity.revoked:
        raise HTTPException(
            status_code=403,
            detail="DID telah dicabut (revoked). Buat identitas baru (renewability) untuk otorisasi.",
        )

    image_bytes = await file.read()
    if not image_bytes:
        raise HTTPException(status_code=400, detail="Berkas citra verifikasi kosong.")

    try:
        token_id, zkp_proof, errors_corrected, expires_at = await asyncio.to_thread(
            fuzzy_extractor_rep_and_prove,
            image_bytes,
            identity.did,
            identity.helper_string_b64,
            identity.public_key_pem,
            scope.strip(),
        )
    except BiometricVerificationError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=422, detail=f"Gagal memverifikasi biometrik: {exc}") from exc
    finally:
        del image_bytes

    zkp_ok, zkp_msg = verify_schnorr_zkp(
        public_key_pem=identity.public_key_pem,
        subject_did=identity.did,
        scope=scope.strip(),
        zkp_proof=zkp_proof,
    )
    if not zkp_ok:
        raise HTTPException(status_code=500, detail=f"Verifikasi internal ZKP gagal: {zkp_msg}")

    token_row = ConsentToken(
        token_id=token_id,
        subject_did=identity.did,
        scope=scope.strip(),
        zkp_proof_json=zkp_proof,
        expires_at=expires_at,
        used=False,
    )
    db.add(token_row)
    db.commit()
    db.refresh(token_row)

    return ConsentTokenResponse(
        token_id=token_row.token_id,
        subject_did=token_row.subject_did,
        scope=token_row.scope,
        zkp_proof_json=token_row.zkp_proof_json,
        bch_bit_errors_corrected=errors_corrected,
        zkp_verified=True,
        expires_at=token_row.expires_at,
        used=token_row.used,
        created_at=token_row.created_at,
    )


@router.post("/revoke/{did:path}", response_model=RevokeDidResponse)
def revoke_did(did: str, db: Session = Depends(get_db)) -> RevokeDidResponse:
    """Revoke an existing DID (ISO/IEC 24745:2022 Revocability)."""
    identity = db.execute(select(VaultIdentity).where(VaultIdentity.did == did)).scalar_one_or_none()
    if identity is None:
        raise HTTPException(status_code=404, detail=f"DID tidak ditemukan: {did}")

    identity.revoked = True
    # Invalidate unused consent tokens linked to this revoked DID
    unused_tokens = db.execute(
        select(ConsentToken).where(ConsentToken.subject_did == did, ConsentToken.used.is_(False))
    ).scalars().all()
    for tok in unused_tokens:
        tok.used = True

    db.commit()
    return RevokeDidResponse(
        did=identity.did,
        revoked=True,
        revoked_at=datetime.now(timezone.utc),
        message="DID berhasil dicabut. Seluruh token ZKP aktif dibatalkan (ISO/IEC 24745:2022 Revocability).",
    )


@router.get("/identities", response_model=list[VaultIdentitySummary])
def list_identities(db: Session = Depends(get_db)) -> list[VaultIdentitySummary]:
    """List enrolled identities (public metadata only; never exposes raw biometrics)."""
    rows = db.execute(select(VaultIdentity).order_by(VaultIdentity.created_at.desc())).scalars().all()
    return [VaultIdentitySummary.model_validate(r) for r in rows]


@router.get("/tokens/{did:path}", response_model=list[dict])
def list_tokens_for_did(did: str, db: Session = Depends(get_db)) -> list[dict]:
    """List ZKP consent tokens issued for a specific DID."""
    rows = (
        db.execute(
            select(ConsentToken)
            .where(ConsentToken.subject_did == did)
            .order_by(ConsentToken.created_at.desc())
        )
        .scalars()
        .all()
    )
    return [
        {
            "token_id": r.token_id,
            "subject_did": r.subject_did,
            "scope": r.scope,
            "expires_at": r.expires_at.isoformat(),
            "used": r.used,
            "created_at": r.created_at.isoformat(),
            "zkp_proof_json": r.zkp_proof_json,
        }
        for r in rows
    ]

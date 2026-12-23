"""PSE Social Media Gatekeeper Router & Sample Scenario Helpers.

Endpoints:
- POST /api/pse/upload
- GET  /api/pse/audits
- GET  /api/pse/audits/{audit_id}
- GET  /api/samples
- GET  /api/samples/{filename}
"""
from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db.database import get_db, is_valid_uuid
from app.db.models import MediaAudit, TakedownCase
from app.modules.saman_engine import evaluate_three_color_matrix, run_parallel_dual_audit
from app.schemas.contracts import (
    AuditStatusColor,
    MediaAuditResponse,
    Path1C2paEvidence,
    Path2ForensicsEvidence,
    SampleInfo,
    SandboxBadges,
)

router = APIRouter(tags=["PSE Gatekeeper & Samples"])

SAMPLE_CATALOG: list[tuple[str, str, str, AuditStatusColor]] = [
    (
        "01_organic_signed.jpg",
        "01 — Foto Organik Terverifikasi",
        "Foto asli ditandatangani C2PA JUMBF perangkat tepercaya (trainedAlgorithmicMedia=false, TSA valid).",
        AuditStatusColor.GREEN,
    ),
    (
        "02_legacy_unverified.jpg",
        "02 — Foto Kamera Lama (Tanpa C2PA)",
        "Foto polos pra-C2PA tanpa manifes JUMBF dan tanpa tanda air TrustMark (Zero-Trust -> Kuning).",
        AuditStatusColor.YELLOW,
    ),
    (
        "03_deepfake_unauth.jpg",
        "03 — Deepfake AI Tanpa Izin ZKP",
        "Konten AI dengan C2PA Dual-Binding (trainedAlgorithmicMedia=true) tanpa token ZKP cawg.identity -> Merah + MK 311.",
        AuditStatusColor.RED,
    ),
    (
        "04_deepfake_stripped.jpg",
        "04 — Deepfake Metadata Dilucuti (JPEG Q=75)",
        "Salinan 03 yang EXIF/JUMBF-nya dihapus & dikompres ulang Q=75 -> dipulihkan via TrustMark /matches/byContent -> Merah.",
        AuditStatusColor.RED,
    ),
]


def _serialize_audit(
    row: MediaAudit,
    auto_case_id: str | None = None,
    rationale: str = "",
) -> MediaAuditResponse:
    settings = get_settings()
    path1 = Path1C2paEvidence.model_validate(row.path1_c2pa_json)
    path2 = Path2ForensicsEvidence.model_validate(row.path2_forensics_json)
    resolved_rationale = rationale.strip()
    if not resolved_rationale:
        _, resolved_rationale = evaluate_three_color_matrix(path1, path2)
    return MediaAuditResponse(
        audit_id=row.audit_id,
        filename=row.filename,
        uploader_handle=row.uploader_handle,
        file_sha256=row.file_sha256,
        perceptual_hash=row.perceptual_hash,
        status_color=AuditStatusColor(row.status_color),
        status_label=row.status_label,
        path1_c2pa_json=path1,
        path2_forensics_json=path2,
        audit_latency_ms=row.audit_latency_ms,
        quarantined=row.quarantined,
        created_at=row.created_at,
        auto_takedown_case_id=auto_case_id,
        decision_rationale=resolved_rationale,
        sandbox_badges=SandboxBadges(psre_mode=settings.psre_mode, tsa_mode=settings.tsa_mode),
    )


@router.post("/api/pse/upload", response_model=MediaAuditResponse)
async def pse_upload_media(
    file: UploadFile = File(...),
    uploader_handle: str = Form("@warga_demo"),
    db: Session = Depends(get_db),
) -> MediaAuditResponse:
    """Receive media upload at PSE social feed, run parallel Dual Linked Evidence Paths, classify GREEN/YELLOW/RED."""
    image_bytes = await file.read()
    if not image_bytes:
        raise HTTPException(status_code=400, detail="Berkas media unggahan kosong.")

    filename = file.filename or "upload.jpg"
    handle = uploader_handle.strip() or "@anonim"

    try:
        audit_row, auto_case_id, rationale = await run_parallel_dual_audit(
            image_bytes=image_bytes,
            filename=filename,
            uploader_handle=handle,
            db=db,
        )
    except Exception as exc:
        raise HTTPException(status_code=422, detail=f"Gagal mengaudit media: {exc}") from exc
    finally:
        del image_bytes

    return _serialize_audit(audit_row, auto_case_id=auto_case_id, rationale=rationale)


@router.get("/api/pse/audits", response_model=list[MediaAuditResponse])
def list_pse_audits(db: Session = Depends(get_db)) -> list[MediaAuditResponse]:
    """List audited media items in the PSE feed (newest first)."""
    rows = db.execute(select(MediaAudit).order_by(MediaAudit.created_at.desc()).limit(50)).scalars().all()
    case_map: dict[str, str] = {}
    if rows:
        audit_ids = [r.audit_id for r in rows]
        cases = db.execute(select(TakedownCase).where(TakedownCase.audit_id.in_(audit_ids))).scalars().all()
        for c in cases:
            case_map.setdefault(c.audit_id, c.case_id)

    return [_serialize_audit(r, auto_case_id=case_map.get(r.audit_id)) for r in rows]


@router.get("/api/pse/audits/{audit_id}", response_model=MediaAuditResponse)
def get_pse_audit(audit_id: str, db: Session = Depends(get_db)) -> MediaAuditResponse:
    """Fetch a single MediaAudit record with full Path 1 & Path 2 provenance details."""
    if not is_valid_uuid(audit_id):
        raise HTTPException(status_code=404, detail=f"Audit tidak ditemukan: {audit_id}")
    row = db.execute(select(MediaAudit).where(MediaAudit.audit_id == audit_id)).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail=f"Audit tidak ditemukan: {audit_id}")
    case_row = db.execute(
        select(TakedownCase).where(TakedownCase.audit_id == audit_id).limit(1)
    ).scalar_one_or_none()
    return _serialize_audit(row, auto_case_id=case_row.case_id if case_row else None)


@router.get("/api/samples", response_model=list[SampleInfo])
def list_samples() -> list[SampleInfo]:
    """List the 4 mandatory test scenario files in `samples/` for quick testing on `/feed`."""
    settings = get_settings()
    samples_dir = settings.resolve_path(settings.samples_dir)
    out: list[SampleInfo] = []
    for fname, title, desc, expected in SAMPLE_CATALOG:
        fpath = samples_dir / fname
        exists = fpath.is_file()
        out.append(
            SampleInfo(
                filename=fname,
                title=title,
                description=desc,
                expected_color=expected,
                exists=exists,
                size_bytes=fpath.stat().st_size if exists else None,
            )
        )
    return out


@router.get("/api/samples/{filename}")
def get_sample_file(filename: str) -> FileResponse:
    """Serve one of the 4 official sample images (strict allowlist prevents path traversal)."""
    allowed = {entry[0] for entry in SAMPLE_CATALOG}
    if filename not in allowed:
        raise HTTPException(status_code=404, detail="Sampel tidak terdaftar.")
    settings = get_settings()
    fpath = settings.resolve_path(settings.samples_dir) / filename
    if not fpath.is_file():
        raise HTTPException(status_code=404, detail="Berkas sampel belum dibuat. Jalankan scripts/generate_samples.py.")
    return FileResponse(path=str(fpath), media_type="image/jpeg", filename=filename)

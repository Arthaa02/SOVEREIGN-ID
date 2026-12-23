"""Pillar 3 Router: SAMAN 2.0 Constitutional Audit Queue, MK 311 Notice, Rapid-Takedown & Counter-Notice.

Endpoints:
- POST /api/saman/report
- GET  /api/saman/cases
- GET  /api/saman/cases/{case_id}
- POST /api/saman/cases/{case_id}/takedown
- POST /api/saman/cases/{case_id}/counter-notice
- POST /api/saman/cases/{case_id}/counter-notice/resolve
- GET  /api/saman/blocked-hashes
"""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session


def _utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)

from app.db.database import get_db, is_valid_uuid
from app.db.models import BlockedHash, ConsentToken, MediaAudit, TakedownCase, VaultIdentity
from app.modules.saman_engine import (
    create_takedown_case,
    execute_takedown,
    resolve_counter_notice,
    submit_counter_notice,
)
from app.modules.vault_zkp import verify_schnorr_zkp
from app.schemas.contracts import (
    AuditStatusColor,
    CounterNoticeDecisionRequest,
    CounterNoticeRequest,
    ReporterType,
    SamanReportRequest,
    TakedownCaseResponse,
    TakedownCategory,
    TakedownStatus,
)

router = APIRouter(prefix="/api/saman", tags=["SAMAN 2.0 Constitutional Audit Engine"])


def _serialize_case(case_row: TakedownCase, db: Session) -> TakedownCaseResponse:
    audit = db.execute(select(MediaAudit).where(MediaAudit.audit_id == case_row.audit_id)).scalar_one_or_none()
    blocked = db.execute(
        select(BlockedHash).where(BlockedHash.source_case_id == case_row.case_id).limit(1)
    ).scalar_one_or_none()

    return TakedownCaseResponse(
        case_id=case_row.case_id,
        audit_id=case_row.audit_id,
        reporter_type=ReporterType(case_row.reporter_type),
        category=TakedownCategory(case_row.category),
        sla_hours=case_row.sla_hours,
        sla_deadline=_utc(case_row.sla_deadline),  # type: ignore[arg-type]
        mk311_notice_json=case_row.mk311_notice_json,
        notice_sent_at=_utc(case_row.notice_sent_at),  # type: ignore[arg-type]
        takedown_status=TakedownStatus(case_row.takedown_status),
        counter_notice_reason=case_row.counter_notice_reason,
        counter_notice_deadline=_utc(case_row.counter_notice_deadline),
        created_at=_utc(case_row.created_at),  # type: ignore[arg-type]
        filename=audit.filename if audit else None,
        uploader_handle=audit.uploader_handle if audit else None,
        status_color=AuditStatusColor(audit.status_color) if audit else None,
        status_label=audit.status_label if audit else None,
        file_sha256=audit.file_sha256 if audit else None,
        perceptual_hash=audit.perceptual_hash if audit else None,
        audit_latency_ms=audit.audit_latency_ms if audit else None,
        path1_c2pa_json=audit.path1_c2pa_json if audit else None,
        path2_forensics_json=audit.path2_forensics_json if audit else None,
        hash_blocked=blocked is not None,
    )


@router.post("/report", response_model=TakedownCaseResponse, status_code=status.HTTP_201_CREATED)
def report_biometric_abuse(
    payload: SamanReportRequest,
    db: Session = Depends(get_db),
) -> TakedownCaseResponse:
    """File a victim (ZKP-verified) or Trusted Flagger report for YELLOW/RED audited media."""
    if not is_valid_uuid(payload.audit_id):
        raise HTTPException(status_code=404, detail=f"MediaAudit tidak ditemukan: {payload.audit_id}")
    audit = db.execute(select(MediaAudit).where(MediaAudit.audit_id == payload.audit_id)).scalar_one_or_none()
    if audit is None:
        raise HTTPException(status_code=404, detail=f"MediaAudit tidak ditemukan: {payload.audit_id}")

    if audit.status_color == AuditStatusColor.GREEN.value:
        raise HTTPException(
            status_code=400,
            detail="Media berstatus Hijau (Organik Terverifikasi) tidak dapat langsung dimasukkan ke antrean deepfake tanpa indikasi manipulasi.",
        )

    rationale_parts: list[str] = []
    if payload.reporter_type == ReporterType.VICTIM_ZKP:
        # Verify victim identity ownership cryptographically via ZKP (no raw biometric uploaded!)
        if not payload.subject_did:
            raise HTTPException(
                status_code=400,
                detail="Pelaporan korban (VICTIM_ZKP) wajib menyertakan subject_did dan bukti ZKP / consent_token_id.",
            )
        identity = db.execute(
            select(VaultIdentity).where(VaultIdentity.did == payload.subject_did)
        ).scalar_one_or_none()
        if identity is None or identity.revoked:
            raise HTTPException(status_code=403, detail="DID pelapor tidak ditemukan atau telah dicabut.")

        zkp_proof = payload.zkp_proof_json
        scope = "abuse_report"
        if payload.consent_token_id and not zkp_proof:
            if not is_valid_uuid(payload.consent_token_id):
                raise HTTPException(status_code=403, detail="Token ZKP pelapor tidak valid.")
            tok = db.execute(
                select(ConsentToken).where(ConsentToken.token_id == payload.consent_token_id)
            ).scalar_one_or_none()
            if tok is None or tok.subject_did != payload.subject_did:
                raise HTTPException(status_code=403, detail="Token ZKP pelapor tidak cocok dengan DID.")
            zkp_proof = tok.zkp_proof_json
            scope = tok.scope

        if not zkp_proof:
            raise HTTPException(status_code=400, detail="Bukti ZKP pelapor wajib disertakan.")

        zkp_ok, zkp_msg = verify_schnorr_zkp(
            public_key_pem=identity.public_key_pem,
            subject_did=identity.did,
            scope=scope,
            zkp_proof=zkp_proof,
            check_expiry=False,
        )
        if not zkp_ok:
            raise HTTPException(status_code=401, detail=f"Verifikasi ZKP pelapor gagal: {zkp_msg}")

        rationale_parts.append(
            f"Laporan penyalahgunaan identitas biometrik terverifikasi Schnorr ZKP oleh pemilik DID {identity.did}."
        )
    else:
        rationale_parts.append(f"Laporan diterima dari {payload.reporter_type.value} untuk audit status {audit.status_color}.")

    if payload.report_notes:
        rationale_parts.append(f"Catatan pelapor: {payload.report_notes.strip()}")

    case_row = create_takedown_case(
        db=db,
        audit=audit,
        reporter_type=payload.reporter_type,
        category=payload.category,
        decision_rationale=" ".join(rationale_parts),
    )
    db.commit()
    db.refresh(case_row)
    return _serialize_case(case_row, db)


@router.get("/cases", response_model=list[TakedownCaseResponse])
def list_saman_cases(db: Session = Depends(get_db)) -> list[TakedownCaseResponse]:
    """List all SAMAN 2.0 takedown cases (newest first)."""
    cases = db.execute(select(TakedownCase).order_by(TakedownCase.created_at.desc())).scalars().all()
    return [_serialize_case(c, db) for c in cases]


@router.get("/cases/{case_id}", response_model=TakedownCaseResponse)
def get_saman_case(case_id: str, db: Session = Depends(get_db)) -> TakedownCaseResponse:
    """Inspect a specific SAMAN 2.0 case including MK 311 notice and Dual Evidence details."""
    if not is_valid_uuid(case_id):
        raise HTTPException(status_code=404, detail=f"Kasus SAMAN tidak ditemukan: {case_id}")
    case_row = db.execute(select(TakedownCase).where(TakedownCase.case_id == case_id)).scalar_one_or_none()
    if case_row is None:
        raise HTTPException(status_code=404, detail=f"Kasus SAMAN tidak ditemukan: {case_id}")
    return _serialize_case(case_row, db)


@router.post("/cases/{case_id}/takedown", response_model=TakedownCaseResponse)
def takedown_saman_case(case_id: str, db: Session = Depends(get_db)) -> TakedownCaseResponse:
    """Execute rapid takedown + hash deduplication blocking (enforcing MK 311 prior notice)."""
    try:
        updated = execute_takedown(case_id=case_id, db=db)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc

    return _serialize_case(updated, db)


@router.post("/cases/{case_id}/counter-notice", response_model=TakedownCaseResponse)
def file_counter_notice(
    case_id: str,
    payload: CounterNoticeRequest,
    db: Session = Depends(get_db),
) -> TakedownCaseResponse:
    """Submit an uploader counter-notice objection with a mandatory 1 x 24 hour decision SLA."""
    reason_full = payload.reason.strip()
    if payload.evidence_url:
        reason_full = f"{reason_full}\n[Tautan Bukti Pembanding: {payload.evidence_url.strip()}]"

    try:
        updated = submit_counter_notice(case_id=case_id, reason=reason_full, db=db)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    return _serialize_case(updated, db)


@router.post("/cases/{case_id}/counter-notice/resolve", response_model=TakedownCaseResponse)
def resolve_case_counter_notice(
    case_id: str,
    payload: CounterNoticeDecisionRequest,
    db: Session = Depends(get_db),
) -> TakedownCaseResponse:
    """Resolve an active counter-notice within the 1 x 24 hour SLA (RESTORE or UPHOLD_TAKEDOWN)."""
    if not is_valid_uuid(case_id):
        raise HTTPException(status_code=404, detail=f"Kasus SAMAN tidak ditemukan: {case_id}")
    case_row = db.execute(select(TakedownCase).where(TakedownCase.case_id == case_id)).scalar_one_or_none()
    if case_row is None:
        raise HTTPException(status_code=404, detail=f"Kasus SAMAN tidak ditemukan: {case_id}")

    updated = resolve_counter_notice(
        db=db,
        case_row=case_row,
        decision=payload.decision,
        reviewer_note=payload.reviewer_note,
    )
    return _serialize_case(updated, db)


@router.get("/blocked-hashes")
def list_blocked_hashes(db: Session = Depends(get_db)) -> list[dict]:
    """List all deduplicated blocked content hashes."""
    rows = db.execute(select(BlockedHash).order_by(BlockedHash.created_at.desc())).scalars().all()
    return [
        {
            "id": r.id,
            "file_sha256": r.file_sha256,
            "perceptual_hash": r.perceptual_hash,
            "source_case_id": r.source_case_id,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]

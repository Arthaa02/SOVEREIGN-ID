"""Pillar 3: SAMAN 2.0 Constitutional Audit Engine.

Implements:
- Parallel Dual Linked Evidence Paths (`asyncio.gather` + `asyncio.to_thread` — Rule 4)
- Strict 3-Color Decision Matrix (`GREEN`, `YELLOW`, `RED` — Section 5 & Rule 3)
- Zero-Trust invariant: stripping metadata/watermarks NEVER produces `GREEN`
- BlockedHash deduplication (SHA-256 exact + pHash perceptual Hamming matching)
- Putusan MK No. 311/PUU-XXIV/2026 written legal notice generation BEFORE takedown (Rule 5)
- Rapid-Takedown SLA (4 hours urgent / 24 hours regular) & Counter-Notice (1 x 24 hours)
"""
from __future__ import annotations

import asyncio
import time
import uuid
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from typing import Any

import imagehash
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db.database import SessionLocal, is_valid_uuid
from app.db.models import BlockedHash, MediaAudit, TakedownCase
from app.modules.c2pa_service import compute_hashes, verify_manifest_or_recover
from app.modules.forensics import analyze_signal_forensics
from app.schemas.contracts import (
    STATUS_LABELS,
    AuditStatusColor,
    MK311NoticePayload,
    Path1C2paEvidence,
    Path2ForensicsEvidence,
    ReporterType,
    SandboxBadges,
    TakedownCategory,
    TakedownStatus,
)

URGENT_CATEGORIES = {
    TakedownCategory.URGENT_NCII,
    TakedownCategory.URGENT_FRAUD,
    TakedownCategory.URGENT_UNREST,
}


def check_blocked_hash_match(
    db: Session,
    file_sha256: str,
    perceptual_hash: str,
) -> tuple[bool, str | None, str | None]:
    """Check if an image matches any previously taken-down hash (exact SHA-256 or pHash Hamming)."""
    settings = get_settings()
    exact = db.execute(
        select(BlockedHash).where(BlockedHash.file_sha256 == file_sha256).limit(1)
    ).scalar_one_or_none()
    if exact is not None:
        return True, "EXACT_SHA256", exact.source_case_id

    try:
        target_phash = imagehash.hex_to_hash(perceptual_hash)
    except Exception:
        return False, None, None

    all_blocked = db.execute(select(BlockedHash)).scalars().all()
    for row in all_blocked:
        try:
            row_phash = imagehash.hex_to_hash(row.perceptual_hash)
            if (target_phash - row_phash) <= settings.phash_hamming_threshold:
                return True, "PERCEPTUAL_HASH", row.source_case_id
        except Exception:
            continue

    return False, None, None


def evaluate_three_color_matrix(
    path1: Path1C2paEvidence,
    path2: Path2ForensicsEvidence,
) -> tuple[AuditStatusColor, str]:
    """Apply the exact 3-Color Decision Matrix (SPEC Section 5).

    Strict Enum: GREEN | YELLOW | RED.
    Zero-Trust invariant: stripping metadata/watermarks NEVER yields GREEN.
    """
    settings = get_settings()

    # ------------------------------------------------------------------
    # RED conditions (Detected Deepfake / Blocked Hash / High Forensics)
    # ------------------------------------------------------------------
    # (a) Matches deduplicated blocked_hashes
    if path1.blocked_hash_match:
        return (
            AuditStatusColor.RED,
            f"Deduplikasi Hash Terblokir ({path1.blocked_hash_match_type}): konten identik/serupa dengan kasus takedown {path1.blocked_hash_source_case_id}.",
        )

    # (b) Path 1 JUMBF detects trainedAlgorithmicMedia==true WITHOUT valid ZKP cawg.identity
    if path1.jumbf_present and path1.trained_algorithmic_media is True and not path1.cawg_identity_valid:
        return (
            AuditStatusColor.RED,
            "Jalur 1 C2PA JUMBF mendeteksi konten AI generatif (trainedAlgorithmicMedia=true) tanpa token otorisasi ZKP cawg.identity v1.3 yang sah.",
        )

    # (c) Metadata JUMBF stripped, recovered via POST /api/matches/byContent as unauthorized AI
    if (
        not path1.jumbf_present
        and path1.soft_binding_recovered
        and path1.trained_algorithmic_media is True
        and not path1.cawg_identity_valid
    ):
        return (
            AuditStatusColor.RED,
            f"Metadata JUMBF terlucuti, tetapi berhasil dipulihkan via Soft-Binding TrustMark ({path1.recovered_manifest_id}) sebagai konten AI tanpa otorisasi ZKP.",
        )

    # (c2) Non-C2PA embedded file metadata (XMP IPTC DigitalSourceType / SD / ComfyUI / Midjourney tags) declares unauthorized AI
    if path1.trained_algorithmic_media is True and not path1.cawg_identity_valid:
        return (
            AuditStatusColor.RED,
            f"Jalur 1 mendeteksi deklarasi metadata AI generatif internal ({path1.cert_issuer or 'Embedded AI Tag'}) tanpa otorisasi ZKP yang sah.",
        )

    # (d) Path 2 Signal Forensics detects forensic_fake_score >= 0.75 (incl. regeneration attack)
    if path2.forensic_fake_score >= settings.forensic_red_threshold:
        return (
            AuditStatusColor.RED,
            f"Jalur 2 Forensik Sinyal mendeteksi skor artefak sintetis/manipulasi tinggi ({path2.forensic_fake_score:.2f} >= {settings.forensic_red_threshold:.2f}).",
        )

    # ------------------------------------------------------------------
    # GREEN conditions (Verified Organic — ALL criteria strictly required)
    # ------------------------------------------------------------------
    path1_organic_valid = (
        path1.jumbf_present
        and path1.jumbf_signature_valid
        and path1.cert_chain_valid
        and path1.signer_role == "TRUSTED_DEVICE"
        and path1.tsa_valid
        and path1.trained_algorithmic_media is False
        and (not path1.cawg_identity_present or path1.cawg_identity_valid)
    )
    if path1_organic_valid and path2.forensic_fake_score < settings.forensic_green_max_threshold:
        return (
            AuditStatusColor.GREEN,
            f"Jalur 1 C2PA JUMBF organik terverifikasi (perangkat tepercaya X.509 + TSA valid) DAN Jalur 2 skor forensik rendah ({path2.forensic_fake_score:.2f} < {settings.forensic_green_max_threshold:.2f}).",
        )

    # ------------------------------------------------------------------
    # YELLOW (Undetectable / Inconclusive — Zero-Trust default)
    # ------------------------------------------------------------------
    if path1.trained_algorithmic_media is True and path1.cawg_identity_valid:
        return (
            AuditStatusColor.YELLOW,
            "Konten sintetis AI memiliki otorisasi ZKP cawg.identity valid, namun bukan tangkapan organik sehingga diklasifikasikan Kuning (perlu transparansi kontekstual).",
        )

    if path1.jumbf_present and not path1.jumbf_signature_valid:
        return (
            AuditStatusColor.YELLOW,
            f"Zero-Trust: manifes C2PA ditemukan tetapi integritas tanda tangan/hash piksel rusak (indikasi suntingan pasca-tangkapan), skor Jalur 2 ({path2.forensic_fake_score:.2f} < {settings.forensic_red_threshold:.2f}).",
        )

    return (
        AuditStatusColor.YELLOW,
        f"Zero-Trust: tidak ditemukan manifes C2PA perangkat organik yang valid/utuh dan skor Jalur 2 berada di zona ragu ({path2.forensic_fake_score:.2f} < {settings.forensic_red_threshold:.2f}).",
    )


def build_mk311_notice(
    audit: MediaAudit,
    case_id: str,
    category: TakedownCategory,
    sla_hours: int,
    decision_rationale: str,
) -> tuple[dict[str, Any], datetime]:
    """Generate mandatory written constitutional legal notice (Putusan MK No. 311/PUU-XXIV/2026)."""
    settings = get_settings()
    now = datetime.now(timezone.utc)
    now_iso = now.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    notice_id = f"BA-MK311-{now.strftime('%Y%m%d')}-{case_id[:8].upper()}"

    p1 = audit.path1_c2pa_json or {}
    p2 = audit.path2_forensics_json or {}

    p1_summary = (
        f"JUMBF={'Ada' if p1.get('jumbf_present') else 'Tidak Ada/Terlucuti'}, "
        f"AI={p1.get('trained_algorithmic_media')}, "
        f"CAWG-ZKP={'Valid' if p1.get('cawg_identity_valid') else 'Tidak Sah/Absen'}, "
        f"SoftBinding={'Pulih (' + str(p1.get('recovered_manifest_id')) + ')' if p1.get('soft_binding_recovered') else ('Terdeteksi' if p1.get('soft_binding_detected') else 'Tidak Ada')}, "
        f"HashBlokir={'Cocok' if p1.get('blocked_hash_match') else 'Tidak'}."
    )
    p2_summary = (
        f"Skor Forensik Sinyal={p2.get('forensic_fake_score', 0.0):.4f} "
        f"(NeuralSwinV2+SRM={p2.get('neural_artifact_score', 0.0):.3f}, "
        f"FFT={p2.get('fft_high_freq_anomaly', 0.0):.3f}, "
        f"DCT={p2.get('dct_block_anomaly', 0.0):.3f}, "
        f"Noise={p2.get('noise_residual_anomaly', 0.0):.3f}, "
        f"Latensi={p2.get('path2_latency_ms', 0.0)} ms)."
    )

    written_reasoning = (
        f"Berdasarkan Audit Bukti Ganda Independen (Dual Linked Evidence Paths, NIST AI 100-4) terhadap berkas "
        f"'{audit.filename}' (SHA-256: {audit.file_sha256[:16]}...), sistem SAMAN 2.0 menetapkan status "
        f"{audit.status_color} ({audit.status_label}). Dasar teknis: {decision_rationale} "
        f"Sesuai mandat Putusan MK Nomor 311/PUU-XXIV/2026, berita acara alasan hukum tertulis ini disampaikan "
        f"secara simultan kepada Penyelenggara Sistem Elektronik (PSE) dan pengunggah ({audit.uploader_handle}) "
        f"sebelum atau bersamaan dengan eksekusi pemutusan akses (SLA {sla_hours} jam, kategori {category.value})."
    )

    payload = MK311NoticePayload(
        notice_id=notice_id,
        legal_basis=[
            "Putusan Mahkamah Konstitusi Nomor 311/PUU-XXIV/2026 (Kewajiban Alasan Hukum Tertulis & Notifikasi Simultan)",
            "UU Nomor 27 Tahun 2022 tentang Pelindungan Data Pribadi (Data Biometrik sebagai Data Pribadi Spesifik)",
            "UU Informasi dan Transaksi Elektronik (ITE) beserta perubahan terkait manipulasi data autentik",
            "PP Nomor 71 Tahun 2019 (PSTE) & Standar Kepatuhan SAMAN 2.0",
        ],
        audit_id=audit.audit_id,
        case_id=case_id,
        filename=audit.filename,
        status_color=AuditStatusColor(audit.status_color),
        category=category,
        sla_hours=sla_hours,
        simultaneous_recipients={
            "pse_operator": "PSE Social Media Gatekeeper (Notifikasi Simultan)",
            "uploader": audit.uploader_handle,
        },
        path1_forensic_summary=p1_summary,
        path2_forensic_summary=p2_summary,
        written_legal_reasoning_id=written_reasoning,
        counter_notice_rights=(
            "Pengunggah berhak mengajukan keberatan (Counter-Notice) melalui kanal resmi SAMAN 2.0 "
            "dengan kewajiban putusan verifikasi ulang maksimal 1 x 24 jam sejak pengajuan diterima."
        ),
        notice_sent_at=now_iso,
        sandbox_badges=SandboxBadges(psre_mode=settings.psre_mode, tsa_mode=settings.tsa_mode),
    )
    return payload.model_dump(mode="json"), now


def create_takedown_case(
    db: Session,
    audit: MediaAudit,
    reporter_type: ReporterType,
    category: TakedownCategory,
    decision_rationale: str,
) -> TakedownCase:
    """Create a SAMAN 2.0 takedown case with mandatory MK 311 written notice (status='NOTIFIED')."""
    case_id = str(uuid.uuid4())
    sla_hours = 4 if category in URGENT_CATEGORIES else 24
    notice_json, notice_sent_at = build_mk311_notice(
        audit=audit,
        case_id=case_id,
        category=category,
        sla_hours=sla_hours,
        decision_rationale=decision_rationale,
    )
    sla_deadline = notice_sent_at + timedelta(hours=sla_hours)

    case_row = TakedownCase(
        case_id=case_id,
        audit_id=audit.audit_id,
        reporter_type=reporter_type.value,
        category=category.value,
        sla_hours=sla_hours,
        sla_deadline=sla_deadline,
        mk311_notice_json=notice_json,
        notice_sent_at=notice_sent_at,
        takedown_status=TakedownStatus.NOTIFIED.value,
    )
    db.add(case_row)
    db.flush()
    return case_row


def execute_case_takedown(db: Session, case_row: TakedownCase) -> TakedownCase:
    """Execute rapid takedown ONLY AFTER verifying MK 311 written notice was generated (Rule 5).

    Also records exact SHA-256 and perceptual hash into `blocked_hashes` for deduplication.
    """
    if not case_row.mk311_notice_json or not case_row.notice_sent_at:
        raise ValueError(
            "Pelanggaran Putusan MK 311/PUU-XXIV/2026: Berita Acara Notifikasi tertulis wajib terbit sebelum takedown."
        )

    audit = db.execute(select(MediaAudit).where(MediaAudit.audit_id == case_row.audit_id)).scalar_one()
    case_row.takedown_status = TakedownStatus.TAKEN_DOWN.value
    audit.quarantined = True

    existing_block = db.execute(
        select(BlockedHash).where(BlockedHash.source_case_id == case_row.case_id)
    ).scalar_one_or_none()
    if existing_block is None:
        db.add(
            BlockedHash(
                file_sha256=audit.file_sha256,
                perceptual_hash=audit.perceptual_hash,
                source_case_id=case_row.case_id,
            )
        )

    db.commit()
    db.refresh(case_row)
    return case_row


def execute_takedown(case_id: str, db: Session | None = None) -> TakedownCase:
    """Execute rapid takedown by `case_id` after verifying `mk311_notice_json` (Rule 5) and blocking hashes."""
    if not is_valid_uuid(case_id):
        raise LookupError(f"Kasus SAMAN tidak ditemukan: {case_id}")
    if db is not None:
        case_row = db.execute(select(TakedownCase).where(TakedownCase.case_id == case_id)).scalar_one_or_none()
        if case_row is None:
            raise LookupError(f"Kasus SAMAN tidak ditemukan: {case_id}")
        return execute_case_takedown(db=db, case_row=case_row)

    with SessionLocal() as owned_db:
        case_row = owned_db.execute(select(TakedownCase).where(TakedownCase.case_id == case_id)).scalar_one_or_none()
        if case_row is None:
            raise LookupError(f"Kasus SAMAN tidak ditemukan: {case_id}")
        return execute_case_takedown(db=owned_db, case_row=case_row)


def submit_counter_notice(
    case_id: str,
    reason: str,
    db: Session | None = None,
) -> TakedownCase:
    """Record an uploader counter-notice by `case_id` with mandatory 1 x 24 hour review deadline (Rule 5)."""
    if not is_valid_uuid(case_id):
        raise LookupError(f"Kasus SAMAN tidak ditemukan: {case_id}")
    def _apply(session: Session) -> TakedownCase:
        case_row = session.execute(select(TakedownCase).where(TakedownCase.case_id == case_id)).scalar_one_or_none()
        if case_row is None:
            raise LookupError(f"Kasus SAMAN tidak ditemukan: {case_id}")
        now = datetime.now(timezone.utc)
        case_row.takedown_status = TakedownStatus.COUNTER_NOTICED.value
        case_row.counter_notice_reason = reason.strip()
        case_row.counter_notice_deadline = now + timedelta(hours=24)
        session.commit()
        session.refresh(case_row)
        return case_row

    if db is not None:
        return _apply(db)
    with SessionLocal() as owned_db:
        return _apply(owned_db)


def resolve_counter_notice(
    db: Session,
    case_row: TakedownCase,
    decision: str,
    reviewer_note: str | None = None,
) -> TakedownCase:
    """Resolve an active counter-notice within the 24-hour constitutional window."""
    audit = db.execute(select(MediaAudit).where(MediaAudit.audit_id == case_row.audit_id)).scalar_one()
    now_iso = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    note_clean = (reviewer_note or "").strip()
    if decision == "RESTORE":
        case_row.takedown_status = TakedownStatus.RESTORED.value
        audit.quarantined = False
        db.execute(delete(BlockedHash).where(BlockedHash.source_case_id == case_row.case_id))
    else:
        case_row.takedown_status = TakedownStatus.TAKEN_DOWN.value
        audit.quarantined = True
        existing_block = db.execute(
            select(BlockedHash).where(BlockedHash.source_case_id == case_row.case_id)
        ).scalar_one_or_none()
        if existing_block is None:
            db.add(
                BlockedHash(
                    file_sha256=audit.file_sha256,
                    perceptual_hash=audit.perceptual_hash,
                    source_case_id=case_row.case_id,
                )
            )

    if note_clean:
        adjudication_line = f"[Putusan Auditor SAMAN 2.0 ({decision}) @ {now_iso}: {note_clean}]"
        existing_reason = (case_row.counter_notice_reason or "").strip()
        case_row.counter_notice_reason = (
            f"{existing_reason}\n{adjudication_line}" if existing_reason else adjudication_line
        )

    db.commit()
    db.refresh(case_row)
    return case_row


async def run_parallel_dual_audit(
    image_bytes: bytes,
    filename: str,
    uploader_handle: str,
    db: Session,
    session_factory: Callable[[], Session] | None = None,
) -> tuple[MediaAudit, str | None, str]:
    """Execute Dual Linked Evidence Paths concurrently via `asyncio.gather` (Rule 4).

    Path 1 (C2PA JUMBF + Soft-Binding TrustMark Recovery + BlockedHash check) and
    Path 2 (Signal Forensics: FFT, DCT, PyTorch SRM, Noise, ELA) run in parallel threads
    without either path mutating the other's raw evidence.
    """
    t0 = time.perf_counter()
    file_sha256, perceptual_hash = await asyncio.to_thread(compute_hashes, image_bytes)

    factory = session_factory or SessionLocal

    def _run_path1_thread() -> Path1C2paEvidence:
        with factory() as thread_db:
            p1 = verify_manifest_or_recover(image_bytes=image_bytes, db=thread_db, filename=filename)
            matched, match_type, source_case_id = check_blocked_hash_match(
                db=thread_db,
                file_sha256=file_sha256,
                perceptual_hash=perceptual_hash,
            )
            if matched:
                p1.blocked_hash_match = True
                p1.blocked_hash_match_type = match_type
                p1.blocked_hash_source_case_id = source_case_id
                p1.verification_notes.append(
                    f"Hash cocok dengan daftar terblokir ({match_type}, kasus={source_case_id})."
                )
            return p1

    # STRICT RULE 4: Execute Path 1 and Path 2 concurrently via asyncio.gather + asyncio.to_thread
    path1_evidence, path2_evidence = await asyncio.gather(
        asyncio.to_thread(_run_path1_thread),
        asyncio.to_thread(analyze_signal_forensics, image_bytes),
    )

    status_color, rationale = evaluate_three_color_matrix(path1_evidence, path2_evidence)
    status_label = STATUS_LABELS[status_color]
    audit_latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    quarantined = status_color == AuditStatusColor.RED

    audit_row = MediaAudit(
        filename=filename,
        uploader_handle=uploader_handle,
        file_sha256=file_sha256,
        perceptual_hash=perceptual_hash,
        status_color=status_color.value,
        status_label=status_label,
        path1_c2pa_json=path1_evidence.model_dump(mode="json"),
        path2_forensics_json=path2_evidence.model_dump(mode="json"),
        audit_latency_ms=audit_latency_ms,
        quarantined=quarantined,
    )
    db.add(audit_row)
    db.flush()

    auto_case_id: str | None = None
    if status_color == AuditStatusColor.RED:
        # Automatically create SAMAN 2.0 urgent case + MK 311 written notice (SLA 4 hours)
        case_row = create_takedown_case(
            db=db,
            audit=audit_row,
            reporter_type=ReporterType.AUTO_PSE,
            category=TakedownCategory.URGENT_NCII,
            decision_rationale=rationale,
        )
        auto_case_id = case_row.case_id

    db.commit()
    db.refresh(audit_row)
    return audit_row, auto_case_id, rationale

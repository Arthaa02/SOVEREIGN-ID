"""SQLAlchemy ORM Models for SOVEREIGN-ID.

CRITICAL PRIVACY INVARIANT (ISO/IEC 24745:2022):
This schema NEVER stores raw face photos, raw audio recordings, or raw 128-d/512-d
biometric embedding vectors.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    Uuid,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.database import Base

# Portable JSONB (uses JSONB on PostgreSQL/Supabase, JSON on SQLite)
JSONVariant = JSON().with_variant(JSONB(), "postgresql")


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _new_uuid() -> str:
    return str(uuid.uuid4())


class VaultIdentity(Base):
    """1. Identitas Terdesentralisasi Warga (hanya publik DID, helper string, dan komitmen hash)."""

    __tablename__ = "vault_identities"

    id: Mapped[str] = mapped_column(Uuid(as_uuid=False), primary_key=True, default=_new_uuid)
    did: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    display_alias: Mapped[str] = mapped_column(String(120), nullable=False)
    public_key_pem: Mapped[str] = mapped_column(Text, nullable=False)
    helper_string_b64: Mapped[str] = mapped_column(Text, nullable=False)
    biometric_commitment: Mapped[str] = mapped_column(String(128), nullable=False)
    vc_json: Mapped[dict[str, Any]] = mapped_column(JSONVariant, nullable=False)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False
    )

    consent_tokens: Mapped[list["ConsentToken"]] = relationship(
        back_populates="identity", cascade="all, delete-orphan"
    )


class ConsentToken(Base):
    """2. Token Otorisasi ZKP Satu Kali (untuk Consent Gate)."""

    __tablename__ = "consent_tokens"

    token_id: Mapped[str] = mapped_column(Uuid(as_uuid=False), primary_key=True, default=_new_uuid)
    subject_did: Mapped[str] = mapped_column(
        String(255), ForeignKey("vault_identities.did"), nullable=False, index=True
    )
    scope: Mapped[str] = mapped_column(String(100), nullable=False)
    zkp_proof_json: Mapped[dict[str, Any]] = mapped_column(JSONVariant, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False
    )

    identity: Mapped["VaultIdentity"] = relationship(back_populates="consent_tokens")


class SoftBindingRegistry(Base):
    """3. Registri Resolusi Soft-Binding Nasional (pemetaan ID watermark -> manifes C2PA)."""

    __tablename__ = "soft_binding_registry"
    __table_args__ = (Index("idx_soft_binding_lookup", "alg", "watermark_value"),)

    id: Mapped[str] = mapped_column(Uuid(as_uuid=False), primary_key=True, default=_new_uuid)
    manifest_id: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    alg: Mapped[str] = mapped_column(String(100), nullable=False)
    watermark_value: Mapped[str] = mapped_column(String(255), nullable=False)
    content_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    perceptual_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    manifest_json: Mapped[dict[str, Any]] = mapped_column(JSONVariant, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False
    )


class MediaAudit(Base):
    """4. Konten & Hasil Audit Bukti Ganda (SAMAN 2.0 & Feed PSE)."""

    __tablename__ = "media_audits"
    __table_args__ = (
        CheckConstraint(
            "status_color IN ('GREEN', 'YELLOW', 'RED')",
            name="ck_media_audits_status_color_3color",
        ),
    )

    audit_id: Mapped[str] = mapped_column(Uuid(as_uuid=False), primary_key=True, default=_new_uuid)
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    uploader_handle: Mapped[str] = mapped_column(String(120), nullable=False)
    file_sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    perceptual_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    status_color: Mapped[str] = mapped_column(String(10), nullable=False)
    status_label: Mapped[str] = mapped_column(String(80), nullable=False)
    path1_c2pa_json: Mapped[dict[str, Any]] = mapped_column(JSONVariant, nullable=False)
    path2_forensics_json: Mapped[dict[str, Any]] = mapped_column(JSONVariant, nullable=False)
    audit_latency_ms: Mapped[float] = mapped_column(Float, nullable=False)
    quarantined: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False
    )

    takedown_cases: Mapped[list["TakedownCase"]] = relationship(
        back_populates="audit", cascade="all, delete-orphan"
    )


class TakedownCase(Base):
    """5. Antrean Rapid-Takedown, Notifikasi MK 311, & Counter-Notice."""

    __tablename__ = "takedown_cases"

    case_id: Mapped[str] = mapped_column(Uuid(as_uuid=False), primary_key=True, default=_new_uuid)
    audit_id: Mapped[str] = mapped_column(
        Uuid(as_uuid=False), ForeignKey("media_audits.audit_id"), nullable=False, index=True
    )
    reporter_type: Mapped[str] = mapped_column(String(50), nullable=False)
    category: Mapped[str] = mapped_column(String(50), nullable=False)
    sla_hours: Mapped[int] = mapped_column(Integer, nullable=False)
    sla_deadline: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    mk311_notice_json: Mapped[dict[str, Any]] = mapped_column(JSONVariant, nullable=False)
    notice_sent_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    takedown_status: Mapped[str] = mapped_column(String(30), nullable=False)
    counter_notice_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    counter_notice_deadline: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False
    )

    audit: Mapped["MediaAudit"] = relationship(back_populates="takedown_cases")
    blocked_hashes: Mapped[list["BlockedHash"]] = relationship(
        back_populates="source_case", cascade="all, delete-orphan"
    )


class BlockedHash(Base):
    """6. Daftar Hash Terblokir (Deduplikasi Salinan Identik)."""

    __tablename__ = "blocked_hashes"

    id: Mapped[str] = mapped_column(Uuid(as_uuid=False), primary_key=True, default=_new_uuid)
    file_sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    perceptual_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    source_case_id: Mapped[str] = mapped_column(
        Uuid(as_uuid=False), ForeignKey("takedown_cases.case_id"), nullable=False, index=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False
    )

    source_case: Mapped["TakedownCase"] = relationship(back_populates="blocked_hashes")

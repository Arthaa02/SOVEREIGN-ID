"""Pydantic v2 data contracts for SOVEREIGN-ID API (Section 4 & 5 of SPEC.md)."""
from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class AuditStatusColor(str, Enum):
    """Strict 3-color classification enum (Rule 3 — no UNDEFINED/other states allowed)."""

    GREEN = "GREEN"
    YELLOW = "YELLOW"
    RED = "RED"


STATUS_LABELS: dict[AuditStatusColor, str] = {
    AuditStatusColor.GREEN: "Organik / Asli Terverifikasi (Verified Organic)",
    AuditStatusColor.YELLOW: "Tidak Dapat Terdeteksi (Undetectable / Inconclusive)",
    AuditStatusColor.RED: "Terdeteksi Deepfake (Detected Deepfake)",
}


class ReporterType(str, Enum):
    VICTIM_ZKP = "VICTIM_ZKP"
    TRUSTED_FLAGGER = "TRUSTED_FLAGGER"
    AUTO_PSE = "AUTO_PSE"


class TakedownCategory(str, Enum):
    URGENT_NCII = "URGENT_NCII"
    URGENT_FRAUD = "URGENT_FRAUD"
    URGENT_UNREST = "URGENT_UNREST"
    REGULAR = "REGULAR"


class TakedownStatus(str, Enum):
    NOTIFIED = "NOTIFIED"
    TAKEN_DOWN = "TAKEN_DOWN"
    COUNTER_NOTICED = "COUNTER_NOTICED"
    RESTORED = "RESTORED"


# ---------------------------------------------------------------------------
# Sandbox Simulation Disclosure
# ---------------------------------------------------------------------------
class SandboxBadges(BaseModel):
    psre_mode: str = "LOCAL_PSRE_SIMULATION"
    tsa_mode: str = "LOCAL_TSA_SIMULATION"


# ---------------------------------------------------------------------------
# Pillar 1: Sovereign Biometric Vault (ISO/IEC 24745:2022)
# ---------------------------------------------------------------------------
class ZkpProofPayload(BaseModel):
    protocol: str = "schnorr-zkp-bch-v1"
    commitment: str
    challenge: str
    response: str
    token_id: str
    expires_at: str


class VaultEnrollResponse(BaseModel):
    id: str
    did: str
    display_alias: str
    public_key_pem: str
    helper_string_b64: str
    biometric_commitment: str
    vc_json: dict[str, Any]
    revoked: bool = False
    created_at: datetime
    privacy_guarantee: str = "ZERO_RAW_BIOMETRICS_PERSISTED (ISO/IEC 24745:2022)"
    sandbox_badges: SandboxBadges = Field(default_factory=SandboxBadges)


class VaultIdentitySummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    did: str
    display_alias: str
    public_key_pem: str
    biometric_commitment: str
    vc_json: dict[str, Any]
    revoked: bool
    created_at: datetime


class ConsentTokenResponse(BaseModel):
    token_id: str
    subject_did: str
    scope: str
    zkp_proof_json: dict[str, Any]
    bch_bit_errors_corrected: int
    zkp_verified: bool
    expires_at: datetime
    used: bool = False
    created_at: datetime


class RevokeDidResponse(BaseModel):
    did: str
    revoked: bool
    revoked_at: datetime
    message: str


# ---------------------------------------------------------------------------
# Pillar 2: C2PA Hard Binding (cawg.identity v1.3) & Soft Binding Resolution
# ---------------------------------------------------------------------------
class CawgReferencedAssertion(BaseModel):
    url: str


class CawgSignerPayload(BaseModel):
    referenced_assertions: list[CawgReferencedAssertion]
    sig_type: str = "cawg.x509.cose"
    role: str = "biometric_subject_consent"


class CawgIdentityData(BaseModel):
    signer_payload: CawgSignerPayload
    credential_type: str = "application/vc"
    subject_did: str
    zkp_consent_proof: ZkpProofPayload


class CawgIdentityAssertion(BaseModel):
    label: Literal["cawg.identity"] = "cawg.identity"
    data: CawgIdentityData


class SoftBindingMatchRequest(BaseModel):
    alg: str = Field(..., examples=["com.adobe.trustmark.Q"])
    hintAlg: str = Field(default="trustmark-bch-100bit")
    hintValue: str


class RecoveredManifestSummary(BaseModel):
    claim_generator: str
    trainedAlgorithmicMedia: bool
    cawg_identity_valid: bool
    tsa_timestamp: str
    signer_cn: str | None = None
    subject_did: str | None = None
    manifest_full: dict[str, Any] = Field(default_factory=dict)


class SoftBindingMatchResponse(BaseModel):
    matched: bool
    manifestId: str | None = None
    endpoint: str | None = None
    recoveredManifest: RecoveredManifestSummary | None = None
    hamming_distance: int | None = None


class ProviderSignMetadata(BaseModel):
    manifest_id: str
    claim_generator: str
    trained_algorithmic_media: bool
    cawg_identity_attached: bool
    cawg_identity_valid: bool
    watermark_embedded: bool
    watermark_alg: str | None = None
    watermark_value: str | None = None
    tsa_timestamp: str
    sandbox_badges: SandboxBadges = Field(default_factory=SandboxBadges)


# ---------------------------------------------------------------------------
# Pillar 3: Dual Linked Evidence Paths & SAMAN 2.0
# ---------------------------------------------------------------------------
class Path1C2paEvidence(BaseModel):
    jumbf_present: bool = False
    jumbf_signature_valid: bool = False
    cert_chain_valid: bool = False
    cert_issuer: str | None = None
    cert_subject: str | None = None
    signer_role: str | None = None  # TRUSTED_DEVICE | AI_PROVIDER | UNKNOWN
    tsa_valid: bool = False
    tsa_timestamp: str | None = None
    tsa_mode: str = "LOCAL_TSA_SIMULATION"
    psre_mode: str = "LOCAL_PSRE_SIMULATION"
    trained_algorithmic_media: bool | None = None
    cawg_identity_present: bool = False
    cawg_identity_valid: bool = False
    cawg_subject_did: str | None = None
    cawg_token_id: str | None = None
    soft_binding_detected: bool = False
    soft_binding_alg: str | None = None
    soft_binding_value: str | None = None
    soft_binding_recovered: bool = False
    recovered_manifest_id: str | None = None
    blocked_hash_match: bool = False
    blocked_hash_match_type: str | None = None  # EXACT_SHA256 | PERCEPTUAL_HASH
    blocked_hash_source_case_id: str | None = None
    path1_latency_ms: float = 0.0
    manifest_summary: dict[str, Any] = Field(default_factory=dict)
    verification_notes: list[str] = Field(default_factory=list)


class Path2ForensicsEvidence(BaseModel):
    forensic_fake_score: float = Field(default=0.0, ge=0.0, le=1.0)
    fft_high_freq_anomaly: float = Field(default=0.0, ge=0.0, le=1.0)
    dct_block_anomaly: float = Field(default=0.0, ge=0.0, le=1.0)
    noise_residual_anomaly: float = Field(default=0.0, ge=0.0, le=1.0)
    ela_compression_anomaly: float = Field(default=0.0, ge=0.0, le=1.0)
    neural_artifact_score: float = Field(default=0.0, ge=0.0, le=1.0)
    regeneration_attack_suspected: bool = False
    path2_latency_ms: float = 0.0
    spectral_bands: dict[str, float] = Field(default_factory=dict)
    analysis_notes: list[str] = Field(default_factory=list)


class MediaAuditResponse(BaseModel):
    audit_id: str
    filename: str
    uploader_handle: str
    file_sha256: str
    perceptual_hash: str
    status_color: AuditStatusColor
    status_label: str
    path1_c2pa_json: Path1C2paEvidence
    path2_forensics_json: Path2ForensicsEvidence
    audit_latency_ms: float
    quarantined: bool
    created_at: datetime
    auto_takedown_case_id: str | None = None
    decision_rationale: str = ""
    sandbox_badges: SandboxBadges = Field(default_factory=SandboxBadges)


class MK311NoticePayload(BaseModel):
    notice_id: str
    constitutional_reference: str = "Putusan Mahkamah Konstitusi Nomor 311/PUU-XXIV/2026"
    legal_basis: list[str]
    audit_id: str
    case_id: str
    filename: str
    status_color: AuditStatusColor
    category: TakedownCategory
    sla_hours: int
    simultaneous_recipients: dict[str, str]
    path1_forensic_summary: str
    path2_forensic_summary: str
    written_legal_reasoning_id: str
    counter_notice_rights: str
    notice_sent_at: str
    sandbox_badges: SandboxBadges = Field(default_factory=SandboxBadges)


class TakedownCaseResponse(BaseModel):
    case_id: str
    audit_id: str
    reporter_type: ReporterType
    category: TakedownCategory
    sla_hours: int
    sla_deadline: datetime
    mk311_notice_json: dict[str, Any]
    notice_sent_at: datetime
    takedown_status: TakedownStatus
    counter_notice_reason: str | None = None
    counter_notice_deadline: datetime | None = None
    created_at: datetime
    # Enriched fields from linked MediaAudit & BlockedHash
    filename: str | None = None
    uploader_handle: str | None = None
    status_color: AuditStatusColor | None = None
    status_label: str | None = None
    file_sha256: str | None = None
    perceptual_hash: str | None = None
    audit_latency_ms: float | None = None
    path1_c2pa_json: dict[str, Any] | None = None
    path2_forensics_json: dict[str, Any] | None = None
    hash_blocked: bool = False


class SamanReportRequest(BaseModel):
    audit_id: str
    reporter_type: ReporterType
    category: TakedownCategory = TakedownCategory.URGENT_NCII
    subject_did: str | None = None
    consent_token_id: str | None = None
    zkp_proof_json: dict[str, Any] | None = None
    report_notes: str | None = None


class CounterNoticeRequest(BaseModel):
    reason: str = Field(..., min_length=10, max_length=2000)
    evidence_url: str | None = None


class CounterNoticeDecisionRequest(BaseModel):
    decision: Literal["RESTORE", "UPHOLD_TAKEDOWN"]
    reviewer_note: str = Field(default="Evaluasi ulang bukti ganda selesai.")


class SampleInfo(BaseModel):
    filename: str
    title: str
    description: str
    expected_color: AuditStatusColor
    exists: bool
    size_bytes: int | None = None

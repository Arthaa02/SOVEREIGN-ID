export type AuditStatusColor = "GREEN" | "YELLOW" | "RED";

export type ReporterType = "VICTIM_ZKP" | "TRUSTED_FLAGGER" | "AUTO_PSE";

export type TakedownCategory =
  | "URGENT_NCII"
  | "URGENT_FRAUD"
  | "URGENT_UNREST"
  | "REGULAR";

export type TakedownStatus =
  | "NOTIFIED"
  | "TAKEN_DOWN"
  | "COUNTER_NOTICED"
  | "RESTORED";

export interface SandboxBadges {
  psre_mode: string;
  tsa_mode: string;
}

export interface HealthResponse {
  status: string;
  service: string;
  version: string;
  database_backend?: string;
  sandbox_badges: SandboxBadges;
  modalities: {
    phase1_active: string[];
    phase2_adapters_ready: string[];
  };
  strict_status_enum: AuditStatusColor[];
}

export interface VaultIdentitySummary {
  id: string;
  did: string;
  display_alias: string;
  public_key_pem: string;
  biometric_commitment: string;
  vc_json: Record<string, unknown>;
  revoked: boolean;
  created_at: string;
}

export interface VaultEnrollResponse extends VaultIdentitySummary {
  helper_string_b64: string;
  privacy_guarantee: string;
  sandbox_badges: SandboxBadges;
}

export interface ConsentTokenResponse {
  token_id: string;
  subject_did: string;
  scope: string;
  zkp_proof_json: Record<string, unknown>;
  bch_bit_errors_corrected?: number;
  zkp_verified?: boolean;
  expires_at: string;
  used: boolean;
  created_at: string;
}

export interface Path1C2paEvidence {
  jumbf_present: boolean;
  jumbf_signature_valid: boolean;
  cert_chain_valid: boolean;
  cert_issuer: string | null;
  cert_subject: string | null;
  signer_role: string | null;
  tsa_valid: boolean;
  tsa_timestamp: string | null;
  tsa_mode: string;
  psre_mode: string;
  trained_algorithmic_media: boolean | null;
  cawg_identity_present: boolean;
  cawg_identity_valid: boolean;
  cawg_subject_did: string | null;
  cawg_token_id: string | null;
  soft_binding_detected: boolean;
  soft_binding_alg: string | null;
  soft_binding_value: string | null;
  soft_binding_recovered: boolean;
  recovered_manifest_id: string | null;
  blocked_hash_match: boolean;
  blocked_hash_match_type: string | null;
  blocked_hash_source_case_id: string | null;
  path1_latency_ms: number;
  manifest_summary: Record<string, unknown>;
  verification_notes: string[];
}

export interface Path2ForensicsEvidence {
  forensic_fake_score: number;
  fft_high_freq_anomaly: number;
  dct_block_anomaly: number;
  noise_residual_anomaly: number;
  ela_compression_anomaly: number;
  neural_artifact_score: number;
  regeneration_attack_suspected: boolean;
  path2_latency_ms: number;
  spectral_bands: Record<string, number>;
  analysis_notes: string[];
}

export interface MediaAuditResponse {
  audit_id: string;
  filename: string;
  uploader_handle: string;
  file_sha256: string;
  perceptual_hash: string;
  status_color: AuditStatusColor;
  status_label: string;
  path1_c2pa_json: Path1C2paEvidence;
  path2_forensics_json: Path2ForensicsEvidence;
  audit_latency_ms: number;
  quarantined: boolean;
  created_at: string;
  auto_takedown_case_id: string | null;
  decision_rationale: string;
  sandbox_badges: SandboxBadges;
}

export interface MK311Notice {
  notice_id: string;
  constitutional_reference: string;
  legal_basis: string[];
  audit_id: string;
  case_id: string;
  filename: string;
  status_color: AuditStatusColor;
  category: TakedownCategory;
  sla_hours: number;
  simultaneous_recipients: {
    pse_operator: string;
    uploader: string;
  };
  path1_forensic_summary: string;
  path2_forensic_summary: string;
  written_legal_reasoning_id: string;
  counter_notice_rights: string;
  notice_sent_at: string;
  sandbox_badges?: SandboxBadges;
}

export interface TakedownCaseResponse {
  case_id: string;
  audit_id: string;
  reporter_type: ReporterType;
  category: TakedownCategory;
  sla_hours: number;
  sla_deadline: string;
  mk311_notice_json: MK311Notice;
  notice_sent_at: string;
  takedown_status: TakedownStatus;
  counter_notice_reason: string | null;
  counter_notice_deadline: string | null;
  created_at: string;
  filename: string | null;
  uploader_handle: string | null;
  status_color: AuditStatusColor | null;
  status_label: string | null;
  file_sha256: string | null;
  perceptual_hash: string | null;
  audit_latency_ms: number | null;
  path1_c2pa_json: Path1C2paEvidence | null;
  path2_forensics_json: Path2ForensicsEvidence | null;
  hash_blocked: boolean;
}

export interface SampleInfo {
  filename: string;
  title: string;
  description: string;
  expected_color: AuditStatusColor;
  exists: boolean;
  size_bytes: number | null;
}

export interface BlockedHashRecord {
  id: string;
  file_sha256: string;
  perceptual_hash: string;
  source_case_id: string;
  created_at: string;
}

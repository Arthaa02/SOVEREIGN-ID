import type {
  BlockedHashRecord,
  ConsentTokenResponse,
  HealthResponse,
  MediaAuditResponse,
  ReporterType,
  SampleInfo,
  TakedownCaseResponse,
  TakedownCategory,
  VaultEnrollResponse,
  VaultIdentitySummary,
} from "./types";

export function getApiBaseUrl(): string {
  const envUrl = process.env.NEXT_PUBLIC_API_BASE_URL;
  if (envUrl !== undefined) {
    // Explicit empty string ("") routes `/api/*` via same-origin Vercel Services rewrite
    return envUrl.trim().replace(/\/$/, "");
  }
  if (typeof window !== "undefined") {
    const host = window.location.hostname;
    if (host !== "localhost" && host !== "127.0.0.1") {
      return "";
    }
  }
  return "http://localhost:8000";
}

async function handleJson<T>(res: Response): Promise<T> {
  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const body = (await res.json()) as { detail?: string };
      if (body?.detail) detail = body.detail;
    } catch {
      // ignore parse errors
    }
    throw new Error(detail);
  }
  return (await res.json()) as T;
}

export async function fetchHealth(): Promise<HealthResponse> {
  const res = await fetch(`${getApiBaseUrl()}/api/health`, { cache: "no-store" });
  return handleJson<HealthResponse>(res);
}

// --- Pillar 1: Vault ---
export async function listIdentities(): Promise<VaultIdentitySummary[]> {
  const res = await fetch(`${getApiBaseUrl()}/api/vault/identities`, { cache: "no-store" });
  return handleJson<VaultIdentitySummary[]>(res);
}

export async function enrollIdentity(
  displayAlias: string,
  file: File
): Promise<VaultEnrollResponse> {
  const form = new FormData();
  form.append("display_alias", displayAlias);
  form.append("file", file);
  const res = await fetch(`${getApiBaseUrl()}/api/vault/enroll`, {
    method: "POST",
    body: form,
  });
  return handleJson<VaultEnrollResponse>(res);
}

export async function createConsentToken(
  did: string,
  scope: string,
  file: File
): Promise<ConsentTokenResponse> {
  const form = new FormData();
  form.append("did", did);
  form.append("scope", scope);
  form.append("file", file);
  const res = await fetch(`${getApiBaseUrl()}/api/vault/consent-token`, {
    method: "POST",
    body: form,
  });
  return handleJson<ConsentTokenResponse>(res);
}

export async function listTokensForDid(did: string): Promise<ConsentTokenResponse[]> {
  const res = await fetch(`${getApiBaseUrl()}/api/vault/tokens/${encodeURIComponent(did)}`, {
    cache: "no-store",
  });
  return handleJson<ConsentTokenResponse[]>(res);
}

export async function revokeDid(did: string): Promise<{ did: string; revoked: boolean; message: string }> {
  const res = await fetch(`${getApiBaseUrl()}/api/vault/revoke/${encodeURIComponent(did)}`, {
    method: "POST",
  });
  return handleJson(res);
}

// --- Pillar 2 & PSE Feed ---
export async function listSamples(): Promise<SampleInfo[]> {
  const res = await fetch(`${getApiBaseUrl()}/api/samples`, { cache: "no-store" });
  return handleJson<SampleInfo[]>(res);
}

export function getSampleImageUrl(filename: string): string {
  return `${getApiBaseUrl()}/api/samples/${encodeURIComponent(filename)}`;
}

export async function fetchSampleAsFile(filename: string): Promise<File> {
  const res = await fetch(getSampleImageUrl(filename), { cache: "no-store" });
  if (!res.ok) {
    throw new Error(`Gagal mengunduh sampel ${filename}`);
  }
  const blob = await res.blob();
  return new File([blob], filename, { type: "image/jpeg" });
}

export async function listPseAudits(): Promise<MediaAuditResponse[]> {
  const res = await fetch(`${getApiBaseUrl()}/api/pse/audits`, { cache: "no-store" });
  return handleJson<MediaAuditResponse[]>(res);
}

export async function uploadPseMedia(
  file: File,
  uploaderHandle: string
): Promise<MediaAuditResponse> {
  const form = new FormData();
  form.append("file", file);
  form.append("uploader_handle", uploaderHandle);
  const res = await fetch(`${getApiBaseUrl()}/api/pse/upload`, {
    method: "POST",
    body: form,
  });
  return handleJson<MediaAuditResponse>(res);
}

export async function signOrganicViaProvider(
  file: File,
  consentTokenId?: string
): Promise<{ file: File; manifestId: string; tsaTimestamp: string }> {
  const form = new FormData();
  form.append("file", file);
  if (consentTokenId?.trim()) {
    form.append("consent_token_id", consentTokenId.trim());
  }
  const res = await fetch(`${getApiBaseUrl()}/api/provider/sign-organic`, {
    method: "POST",
    body: form,
  });
  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const body = (await res.json()) as { detail?: string };
      if (body?.detail) detail = body.detail;
    } catch {
      // ignore
    }
    throw new Error(detail);
  }
  const blob = await res.blob();
  const outFile = new File([blob], `organic_signed_${file.name.replace(/\.[^.]+$/, "")}.jpg`, {
    type: blob.type || "image/jpeg",
  });
  return {
    file: outFile,
    manifestId: res.headers.get("X-Sovereign-Manifest-Id") || "",
    tsaTimestamp: res.headers.get("X-Sovereign-TSA-Timestamp") || "",
  };
}

export async function signAiViaProvider(
  file: File,
  consentTokenId?: string,
  embedWatermark = true
): Promise<{
  file: File;
  manifestId: string;
  watermarkAlg: string;
  watermarkValue: string;
  cawgValid: boolean;
}> {
  const form = new FormData();
  form.append("file", file);
  form.append("embed_watermark", String(embedWatermark));
  if (consentTokenId?.trim()) {
    form.append("consent_token_id", consentTokenId.trim());
  }
  const res = await fetch(`${getApiBaseUrl()}/api/provider/sign-ai`, {
    method: "POST",
    body: form,
  });
  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const body = (await res.json()) as { detail?: string };
      if (body?.detail) detail = body.detail;
    } catch {
      // ignore
    }
    throw new Error(detail);
  }
  const blob = await res.blob();
  const outFile = new File([blob], `ai_dualbound_${file.name.replace(/\.[^.]+$/, "")}.jpg`, {
    type: blob.type || "image/jpeg",
  });
  return {
    file: outFile,
    manifestId: res.headers.get("X-Sovereign-Manifest-Id") || "",
    watermarkAlg: res.headers.get("X-Sovereign-Watermark-Alg") || "",
    watermarkValue: res.headers.get("X-Sovereign-Watermark-Value") || "",
    cawgValid: res.headers.get("X-Sovereign-CAWG-Valid") === "true",
  };
}

// --- Pillar 3: SAMAN 2.0 ---
export async function listSamanCases(): Promise<TakedownCaseResponse[]> {
  const res = await fetch(`${getApiBaseUrl()}/api/saman/cases`, { cache: "no-store" });
  return handleJson<TakedownCaseResponse[]>(res);
}

export async function listBlockedHashes(): Promise<BlockedHashRecord[]> {
  const res = await fetch(`${getApiBaseUrl()}/api/saman/blocked-hashes`, { cache: "no-store" });
  return handleJson<BlockedHashRecord[]>(res);
}

export async function reportToSaman(payload: {
  audit_id: string;
  reporter_type: ReporterType;
  category: TakedownCategory;
  subject_did?: string;
  consent_token_id?: string;
  report_notes?: string;
}): Promise<TakedownCaseResponse> {
  const res = await fetch(`${getApiBaseUrl()}/api/saman/report`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  return handleJson<TakedownCaseResponse>(res);
}

export async function executeCaseTakedown(caseId: string): Promise<TakedownCaseResponse> {
  const res = await fetch(`${getApiBaseUrl()}/api/saman/cases/${encodeURIComponent(caseId)}/takedown`, {
    method: "POST",
  });
  return handleJson<TakedownCaseResponse>(res);
}

export async function submitCounterNotice(
  caseId: string,
  reason: string,
  evidenceUrl?: string
): Promise<TakedownCaseResponse> {
  const res = await fetch(
    `${getApiBaseUrl()}/api/saman/cases/${encodeURIComponent(caseId)}/counter-notice`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ reason, evidence_url: evidenceUrl || null }),
    }
  );
  return handleJson<TakedownCaseResponse>(res);
}

export async function resolveCounterNotice(
  caseId: string,
  decision: "RESTORE" | "UPHOLD_TAKEDOWN",
  reviewerNote?: string
): Promise<TakedownCaseResponse> {
  const res = await fetch(
    `${getApiBaseUrl()}/api/saman/cases/${encodeURIComponent(caseId)}/counter-notice/resolve`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        decision,
        reviewer_note: reviewerNote || "Keputusan adjudikasi Counter-Notice SAMAN 2.0.",
      }),
    }
  );
  return handleJson<TakedownCaseResponse>(res);
}

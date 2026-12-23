"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import {
  AlertOctagon,
  CheckCircle2,
  Clock,
  Copy,
  FileCode2,
  Fingerprint,
  KeyRound,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Upload,
} from "lucide-react";
import {
  createConsentToken,
  enrollIdentity,
  fetchSampleAsFile,
  listIdentities,
  listPseAudits,
  listTokensForDid,
  reportToSaman,
  revokeDid,
} from "@/lib/api";
import type {
  ConsentTokenResponse,
  MediaAuditResponse,
  TakedownCategory,
  VaultIdentitySummary,
} from "@/lib/types";

function formatRemaining(isoDate: string): string {
  const diffSec = Math.floor((new Date(isoDate).getTime() - Date.now()) / 1000);
  if (diffSec <= 0) return "Kedaluwarsa";
  const m = Math.floor(diffSec / 60);
  const s = diffSec % 60;
  return `${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
}

async function normalizeFacePhotoSize(file: File): Promise<File> {
  if (file.size <= 3.8 * 1024 * 1024) return file;
  const objectUrl = URL.createObjectURL(file);
  try {
    const img = await new Promise<HTMLImageElement>((resolve, reject) => {
      const el = new Image();
      el.onload = () => resolve(el);
      el.onerror = () => reject(new Error("Gagal membaca foto wajah."));
      el.src = objectUrl;
    });
    const maxDim = 1600;
    const scale = Math.min(1, maxDim / Math.max(img.naturalWidth || 1, img.naturalHeight || 1));
    const canvas = document.createElement("canvas");
    canvas.width = Math.max(1, Math.round(img.naturalWidth * scale));
    canvas.height = Math.max(1, Math.round(img.naturalHeight * scale));
    const ctx = canvas.getContext("2d");
    if (!ctx) return file;
    ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
    const blob = await new Promise<Blob>((resolve, reject) => {
      canvas.toBlob(
        (b) => (b ? resolve(b) : reject(new Error("Gagal menyesuaikan ukuran foto."))),
        "image/jpeg",
        0.92
      );
    });
    return new File([blob], file.name, { type: "image/jpeg" });
  } finally {
    URL.revokeObjectURL(objectUrl);
  }
}

export default function VaultPage() {
  const [identities, setIdentities] = useState<VaultIdentitySummary[]>([]);
  const [selectedDid, setSelectedDid] = useState<string>("");
  const [tokens, setTokens] = useState<ConsentTokenResponse[]>([]);
  const [audits, setAudits] = useState<MediaAuditResponse[]>([]);

  // Enroll form
  const [displayAlias, setDisplayAlias] = useState("Warga-Nusantara-01");
  const [enrollFile, setEnrollFile] = useState<File | null>(null);
  const [enrolling, setEnrolling] = useState(false);

  // Consent token form
  const [verifyFile, setVerifyFile] = useState<File | null>(null);
  const [scope, setScope] = useState("portrait_edit");
  const [generatingToken, setGeneratingToken] = useState(false);
  const [latestToken, setLatestToken] = useState<ConsentTokenResponse | null>(null);

  // Abuse report panel
  const [showReportPanel, setShowReportPanel] = useState(false);
  const [reportAuditId, setReportAuditId] = useState("");
  const [reportCategory, setReportCategory] = useState<TakedownCategory>("URGENT_NCII");
  const [reportTokenId, setReportTokenId] = useState("");
  const [reportNotes, setReportNotes] = useState(
    "Penyalahgunaan identitas biometrik tanpa persetujuan ZKP."
  );
  const [reporting, setReporting] = useState(false);
  const [createdCaseId, setCreatedCaseId] = useState<string | null>(null);

  // UI state
  const [showVcJson, setShowVcJson] = useState(false);
  const [revoking, setRevoking] = useState(false);
  const [feedback, setFeedback] = useState<{ type: "ok" | "err"; text: string } | null>(null);
  const [, setTick] = useState(0);

  const selectedIdentity = identities.find((i) => i.did === selectedDid) ?? identities[0] ?? null;
  const activeDid = selectedIdentity?.did ?? "";

  const refreshAll = useCallback(async () => {
    try {
      const [idList, auditList] = await Promise.all([listIdentities(), listPseAudits()]);
      setIdentities(idList);
      setAudits(auditList);
      setSelectedDid((prev) =>
        prev && idList.some((x) => x.did === prev) ? prev : (idList[0]?.did ?? "")
      );
      const reportable = auditList.filter((a) => a.status_color !== "GREEN");
      setReportAuditId((prev) =>
        prev && reportable.some((a) => a.audit_id === prev)
          ? prev
          : (reportable[0]?.audit_id ?? "")
      );
    } catch (err) {
      setFeedback({ type: "err", text: err instanceof Error ? err.message : "Gagal memuat data." });
    }
  }, []);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  useEffect(() => {
    if (!activeDid) {
      setTokens([]);
      setReportTokenId("");
      return;
    }
    let cancelled = false;
    listTokensForDid(activeDid)
      .then((list) => {
        if (cancelled) return;
        setTokens(list);
        setReportTokenId((prev) =>
          prev && list.some((t) => t.token_id === prev)
            ? prev
            : (list.find((t) => !t.used)?.token_id ?? list[0]?.token_id ?? "")
        );
      })
      .catch(() => {
        if (!cancelled) {
          setTokens([]);
          setReportTokenId("");
        }
      });
    return () => {
      cancelled = true;
    };
  }, [activeDid]);

  useEffect(() => {
    const id = setInterval(() => setTick((t) => t + 1), 1000);
    return () => clearInterval(id);
  }, []);

  async function handleLoadSampleFace(target: "enroll" | "verify") {
    try {
      const f = await fetchSampleAsFile("01_organic_signed.jpg");
      if (target === "enroll") setEnrollFile(f);
      else setVerifyFile(f);
      setFeedback({
        type: "ok",
        text: `Foto wajah sampel (${f.name}) dimuat ke memori browser untuk simulasi ${
          target === "enroll" ? "enrolmen" : "verifikasi BCH"
        }.`,
      });
    } catch (err) {
      setFeedback({ type: "err", text: err instanceof Error ? err.message : "Gagal memuat sampel." });
    }
  }

  async function handleEnroll(e: React.FormEvent) {
    e.preventDefault();
    if (!enrollFile) {
      setFeedback({
        type: "err",
        text: "Pilih foto wajah terlebih dahulu (atau klik Muat Foto Sampel Uji).",
      });
      return;
    }
    setEnrolling(true);
    setFeedback(null);
    try {
      const safeFile = await normalizeFacePhotoSize(enrollFile);
      const res = await enrollIdentity(displayAlias, safeFile);
      setSelectedDid(res.did);
      setVerifyFile(safeFile);
      setFeedback({
        type: "ok",
        text: `Enrolmen berhasil! DID ${res.did} aktif. Foto mentah & embedding 512-d telah dihapus dari RAM.`,
      });
      await refreshAll();
    } catch (err) {
      setFeedback({ type: "err", text: err instanceof Error ? err.message : "Enrolmen gagal." });
    } finally {
      setEnrolling(false);
    }
  }

  async function handleGenerateToken(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedIdentity) return;
    if (!verifyFile) {
      setFeedback({
        type: "err",
        text: "Unggah foto verifikasi wajah untuk menjalankan BCH Fuzzy Extractor Rep().",
      });
      return;
    }
    setGeneratingToken(true);
    setFeedback(null);
    try {
      const safeVerify = await normalizeFacePhotoSize(verifyFile);
      const tok = await createConsentToken(selectedIdentity.did, scope, safeVerify);
      setLatestToken(tok);
      setReportTokenId(tok.token_id);
      setFeedback({
        type: "ok",
        text: `One-Time ZKP Consent Token diterbitkan (koreksi BCH: ${tok.bch_bit_errors_corrected ?? 0} bit, Schnorr P-256 terverifikasi).`,
      });
      const updatedTokens = await listTokensForDid(selectedIdentity.did);
      setTokens(updatedTokens);
    } catch (err) {
      setFeedback({
        type: "err",
        text: err instanceof Error ? err.message : "Verifikasi biometrik ditolak.",
      });
    } finally {
      setGeneratingToken(false);
    }
  }

  async function handleRevoke() {
    if (!selectedIdentity) return;
    setRevoking(true);
    setFeedback(null);
    try {
      const res = await revokeDid(selectedIdentity.did);
      setFeedback({ type: "ok", text: res.message });
      await refreshAll();
    } catch (err) {
      setFeedback({ type: "err", text: err instanceof Error ? err.message : "Gagal mencabut DID." });
    } finally {
      setRevoking(false);
    }
  }

  async function handleVictimReport(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedIdentity || !reportAuditId || !reportTokenId) {
      setFeedback({
        type: "err",
        text: "Pastikan DID aktif, token ZKP sudah dibuat, dan media Kuning/Merah dipilih.",
      });
      return;
    }
    setReporting(true);
    setFeedback(null);
    try {
      const c = await reportToSaman({
        audit_id: reportAuditId,
        reporter_type: "VICTIM_ZKP",
        category: reportCategory,
        subject_did: selectedIdentity.did,
        consent_token_id: reportTokenId,
        report_notes: reportNotes,
      });
      setCreatedCaseId(c.case_id);
      setFeedback({
        type: "ok",
        text: `Laporan penyalahgunaan biometrik (VICTIM_ZKP) diterima SAMAN 2.0! Kasus ${c.case_id} dibuat dengan SLA ${c.sla_hours} jam & Berita Acara MK 311.`,
      });
    } catch (err) {
      setFeedback({ type: "err", text: err instanceof Error ? err.message : "Pelaporan gagal." });
    } finally {
      setReporting(false);
    }
  }

  const reportableAudits = audits.filter((a) => a.status_color !== "GREEN");
  const zkpProof = latestToken?.zkp_proof_json as Record<string, string> | undefined;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <span className="font-mono text-[11px] font-bold uppercase tracking-widest text-emerald-700">
            Layar 1 · Pilar 1 · ISO/IEC 24745:2022
          </span>
          <h1 className="text-2xl font-extrabold text-slate-900">
            Sovereign Biometric Vault (Warga)
          </h1>
          <p className="text-xs text-slate-600">
            Proteksi templat biometrik lokal via BCH Fuzzy Extractor + Schnorr ZKP + W3C DID/VC 2.0
            (Zero Raw Biometrics).
          </p>
        </div>
        <button
          type="button"
          onClick={() => void refreshAll()}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-700 shadow-sm transition hover:bg-slate-50"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          Muat Ulang
        </button>
      </div>

      {feedback && (
        <div
          className={`rounded-xl border px-4 py-3 text-xs font-medium ${
            feedback.type === "ok"
              ? "border-emerald-200 bg-emerald-50 text-emerald-900"
              : "border-red-200 bg-red-50 text-red-900"
          }`}
        >
          {feedback.text}
        </div>
      )}

      {/* Mobile-First Vault Card (left) + Local Enrollment & Directory (right) */}
      <div className="grid gap-6 lg:grid-cols-12">
        {/* Mobile-First Card */}
        <div className="lg:col-span-5">
          <div className="mx-auto max-w-md overflow-hidden rounded-3xl border border-slate-200 bg-white shadow-lg">
            {/* Mobile Card Header */}
            <div className="border-b border-slate-200 bg-slate-50 px-5 py-4">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <div className="flex h-8 w-8 items-center justify-center rounded-xl bg-emerald-600 text-white">
                    <Fingerprint className="h-4 w-4" />
                  </div>
                  <span className="text-xs font-extrabold tracking-wider text-slate-900">
                    DOMPET BIOMETRIK LOKAL
                  </span>
                </div>
                <span className="rounded-md border border-slate-200 bg-white px-2 py-0.5 font-mono text-[10px] font-semibold text-slate-600">
                  Zero Raw Biometrics
                </span>
              </div>

              {selectedIdentity ? (
                <div className="mt-4 space-y-2.5">
                  <div
                    className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-[11px] font-bold ${
                      selectedIdentity.revoked
                        ? "border-red-300 bg-red-50 text-red-800"
                        : "border-emerald-300 bg-emerald-50 text-emerald-900"
                    }`}
                  >
                    {selectedIdentity.revoked ? (
                      <>
                        <ShieldOff className="h-3.5 w-3.5 shrink-0" />
                        <span>DID Dicabut (Revoked)</span>
                      </>
                    ) : (
                      <>
                        <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-emerald-700" />
                        <span>
                          DID Aktif — Enkripsi Lokal ISO/IEC 24745:2022 — Simulasi PSrE Induk
                        </span>
                      </>
                    )}
                  </div>

                  <div className="space-y-1.5 rounded-2xl border border-slate-200 bg-white p-3.5 shadow-sm">
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-bold text-slate-900">
                        {selectedIdentity.display_alias}
                      </span>
                      <button
                        type="button"
                        onClick={() => setShowVcJson((v) => !v)}
                        className="inline-flex items-center gap-1 font-mono text-[10px] font-semibold text-sky-700 hover:underline"
                      >
                        <FileCode2 className="h-3 w-3" />
                        {showVcJson ? "Tutup VC 2.0" : "Lihat W3C VC 2.0"}
                      </button>
                    </div>
                    <p className="break-all font-mono text-[11px] font-semibold text-emerald-800">
                      {selectedIdentity.did}
                    </p>
                    <p className="font-mono text-[10px] text-slate-500">
                      Komitmen SHA-256: {selectedIdentity.biometric_commitment.slice(0, 28)}...
                    </p>
                  </div>

                  {showVcJson && (
                    <pre className="max-h-48 overflow-auto rounded-xl border border-slate-200 bg-slate-900 p-3 font-mono text-[10px] text-slate-100">
                      {JSON.stringify(selectedIdentity.vc_json, null, 2)}
                    </pre>
                  )}
                </div>
              ) : (
                <div className="mt-4 rounded-xl border border-dashed border-slate-300 bg-white p-4 text-center text-xs text-slate-500">
                  Belum ada DID terdaftar. Lakukan enrolmen biometrik lokal di formulir di samping.
                </div>
              )}
            </div>

            {/* Interactive Controls inside Mobile Card */}
            <div className="space-y-4 p-5">
              {/* 1. One-Time ZKP Consent Token Form */}
              <form
                onSubmit={(e) => void handleGenerateToken(e)}
                className="space-y-3 rounded-2xl border border-slate-200 bg-slate-50/70 p-4"
              >
                <div className="flex items-center justify-between">
                  <h2 className="flex items-center gap-1.5 text-xs font-bold text-slate-900">
                    <KeyRound className="h-4 w-4 text-sky-700" />
                    One-Time ZKP Consent Token
                  </h2>
                  <button
                    type="button"
                    onClick={() => void handleLoadSampleFace("verify")}
                    className="font-mono text-[10px] font-semibold text-sky-700 hover:underline"
                  >
                    Muat Sampel Wajah
                  </button>
                </div>

                <div className="space-y-1.5">
                  <label className="block text-[11px] font-semibold text-slate-600">
                    Ruang Lingkup Otorisasi (Scope)
                  </label>
                  <select
                    value={scope}
                    onChange={(e) => setScope(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900"
                  >
                    <option value="portrait_edit">portrait_edit (Suntingan Potret)</option>
                    <option value="commercial_synthesis">
                      commercial_synthesis (Sintesis Komersial)
                    </option>
                    <option value="abuse_report">abuse_report (Pelaporan Korban ZKP)</option>
                  </select>
                </div>

                <div className="space-y-1.5">
                  <label className="block text-[11px] font-semibold text-slate-600">
                    Foto Verifikasi Wajah (BCH Fuzzy Extractor Rep())
                  </label>
                  <input
                    type="file"
                    accept="image/jpeg,image/png,image/webp"
                    onChange={(e) => setVerifyFile(e.target.files?.[0] ?? null)}
                    className="block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-[11px] text-slate-700 file:mr-2 file:rounded file:border-0 file:bg-slate-900 file:px-2.5 file:py-1 file:text-[11px] file:font-semibold file:text-white"
                  />
                  {verifyFile && (
                    <p className="font-mono text-[10px] font-semibold text-emerald-700">
                      Siap di RAM: {verifyFile.name}
                    </p>
                  )}
                </div>

                <button
                  type="submit"
                  disabled={!selectedIdentity || selectedIdentity.revoked || generatingToken}
                  className="w-full rounded-xl bg-sky-600 px-4 py-2.5 text-xs font-bold text-white shadow-sm transition hover:bg-sky-700 disabled:cursor-not-allowed disabled:opacity-40"
                >
                  {generatingToken
                    ? "Menjalankan BCH Rep() & Schnorr ZKP..."
                    : "Buat Token Persetujuan ZKP"}
                </button>

                {latestToken && (
                  <div className="space-y-2 rounded-xl border border-emerald-200 bg-emerald-50 p-3">
                    <div className="flex items-center justify-between text-[11px] font-bold text-emerald-900">
                      <span className="inline-flex items-center gap-1">
                        <CheckCircle2 className="h-3.5 w-3.5 text-emerald-700" />
                        Token ZKP Terverifikasi
                      </span>
                      <span className="inline-flex items-center gap-1 font-mono text-[10px]">
                        <Clock className="h-3 w-3" />
                        {formatRemaining(latestToken.expires_at)}
                      </span>
                    </div>
                    <div className="flex items-center justify-between gap-2 rounded-lg border border-emerald-200 bg-white px-2.5 py-1.5 font-mono text-[10px] font-semibold text-slate-900">
                      <span className="truncate">{latestToken.token_id}</span>
                      <button
                        type="button"
                        onClick={() => void navigator.clipboard.writeText(latestToken.token_id)}
                        className="text-slate-500 hover:text-slate-900"
                        title="Salin Token ID"
                      >
                        <Copy className="h-3 w-3" />
                      </button>
                    </div>
                    {zkpProof && (
                      <div className="space-y-0.5 rounded-lg border border-emerald-200/80 bg-white/80 p-2 font-mono text-[10px] text-slate-700">
                        <p>
                          <strong>Protokol:</strong> {zkpProof.protocol ?? "schnorr-zkp-bch-v1"} (BCH
                          koreksi: {latestToken.bch_bit_errors_corrected ?? 0} bit)
                        </p>
                        <p className="truncate">
                          <strong>Commitment:</strong> {zkpProof.commitment?.slice(0, 26)}...
                        </p>
                        <p className="truncate">
                          <strong>Challenge:</strong> {zkpProof.challenge?.slice(0, 26)}...
                        </p>
                        <p className="truncate">
                          <strong>Response:</strong> {zkpProof.response?.slice(0, 26)}...
                        </p>
                      </div>
                    )}
                    <p className="font-mono text-[10px] text-emerald-900">
                      Kedaluwarsa: {new Date(latestToken.expires_at).toLocaleString("id-ID")}
                    </p>
                  </div>
                )}
              </form>

              {/* 2. Revoke DID + Report Biometric Abuse buttons */}
              <div className="grid grid-cols-2 gap-2.5">
                <button
                  type="button"
                  onClick={() => void handleRevoke()}
                  disabled={!selectedIdentity || selectedIdentity.revoked || revoking}
                  className="inline-flex items-center justify-center gap-1.5 rounded-xl border border-red-300 bg-red-50 px-3 py-2.5 text-xs font-bold text-red-800 transition hover:bg-red-100 disabled:cursor-not-allowed disabled:opacity-40"
                >
                  <ShieldOff className="h-3.5 w-3.5" />
                  <span>{revoking ? "Mencabut..." : "Cabut DID"}</span>
                </button>
                <button
                  type="button"
                  onClick={() => setShowReportPanel((v) => !v)}
                  disabled={!selectedIdentity || selectedIdentity.revoked}
                  className="inline-flex items-center justify-center gap-1.5 rounded-xl border border-amber-400 bg-amber-50 px-3 py-2.5 text-xs font-bold text-amber-950 transition hover:bg-amber-100 disabled:cursor-not-allowed disabled:opacity-40"
                >
                  <ShieldAlert className="h-3.5 w-3.5 text-amber-700" />
                  <span>Laporkan Penyalahgunaan (ZKP)</span>
                </button>
              </div>

              {/* 3. Victim ZKP Report Panel */}
              {showReportPanel && selectedIdentity && (
                <form
                  onSubmit={(e) => void handleVictimReport(e)}
                  className="space-y-3 rounded-2xl border border-amber-300 bg-amber-50/70 p-4"
                >
                  <h3 className="flex items-center gap-1.5 text-xs font-bold text-amber-950">
                    <AlertOctagon className="h-4 w-4 text-amber-700" />
                    Laporkan Penyalahgunaan Biometrik (VICTIM_ZKP)
                  </h3>
                  <div className="space-y-1">
                    <label className="block text-[11px] font-semibold text-slate-700">
                      Pilih Media Kuning/Merah di Feed PSE
                    </label>
                    <select
                      value={reportAuditId}
                      onChange={(e) => setReportAuditId(e.target.value)}
                      className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-2 text-xs text-slate-900"
                    >
                      {reportableAudits.length === 0 && (
                        <option value="">(Unggah media Kuning/Merah di Feed PSE dahulu)</option>
                      )}
                      {reportableAudits.map((a) => (
                        <option key={a.audit_id} value={a.audit_id}>
                          [{a.status_color}] {a.filename} ({a.uploader_handle})
                        </option>
                      ))}
                    </select>
                  </div>

                  <div className="grid grid-cols-2 gap-2">
                    <div>
                      <label className="block text-[11px] font-semibold text-slate-700">
                        Kategori SLA
                      </label>
                      <select
                        value={reportCategory}
                        onChange={(e) => setReportCategory(e.target.value as TakedownCategory)}
                        className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-2 py-1.5 text-xs text-slate-900"
                      >
                        <option value="URGENT_NCII">URGENT_NCII (4 Jam)</option>
                        <option value="URGENT_FRAUD">URGENT_FRAUD (4 Jam)</option>
                        <option value="URGENT_UNREST">URGENT_UNREST (4 Jam)</option>
                        <option value="REGULAR">REGULAR (24 Jam)</option>
                      </select>
                    </div>
                    <div>
                      <label className="block text-[11px] font-semibold text-slate-700">
                        Token ZKP Bukti
                      </label>
                      <select
                        value={reportTokenId}
                        onChange={(e) => setReportTokenId(e.target.value)}
                        className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-2 py-1.5 font-mono text-[11px] text-slate-900"
                      >
                        {tokens.length === 0 && <option value="">Buat token ZKP dahulu</option>}
                        {tokens.map((t) => (
                          <option key={t.token_id} value={t.token_id}>
                            {t.token_id.slice(0, 12)}... ({t.scope})
                          </option>
                        ))}
                      </select>
                    </div>
                  </div>

                  <textarea
                    rows={2}
                    value={reportNotes}
                    onChange={(e) => setReportNotes(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900"
                  />

                  <button
                    type="submit"
                    disabled={reporting || !reportAuditId || !reportTokenId}
                    className="w-full rounded-xl bg-amber-500 px-4 py-2 text-xs font-bold text-slate-950 shadow-sm transition hover:bg-amber-600 disabled:opacity-40"
                  >
                    {reporting
                      ? "Mengirim Bukti ZKP ke /api/saman/report..."
                      : "Kirim Laporan Korban (ZKP)"}
                  </button>

                  {createdCaseId && (
                    <Link
                      href={`/saman?case=${encodeURIComponent(createdCaseId)}`}
                      className="block rounded-lg border border-emerald-300 bg-emerald-50 py-2 text-center text-xs font-bold text-emerald-800 hover:bg-emerald-100"
                    >
                      Lihat Kasus &amp; Berita Acara MK 311 di SAMAN 2.0 →
                    </Link>
                  )}
                </form>
              )}
            </div>
          </div>
        </div>

        {/* Right Side: Local Enrollment Form + DID Directory + Issued Tokens */}
        <div className="space-y-6 lg:col-span-7">
          <form
            onSubmit={(e) => void handleEnroll(e)}
            className="space-y-4 rounded-2xl border border-slate-200 bg-white p-6 shadow-sm"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-base font-bold text-slate-900">
                  Enrolmen Wajah Lokal (Proses Murni di RAM)
                </h2>
                <p className="text-xs text-slate-600">
                  Foto wajah diekstrak menjadi embedding 512-d FaceNet di memori, diproses lewat
                  BCH(255,21,t=55) Fuzzy Extractor, lalu dihapus seketika.
                </p>
              </div>
              <button
                type="button"
                onClick={() => void handleLoadSampleFace("enroll")}
                className="rounded-lg border border-sky-300 bg-sky-50 px-3 py-1.5 text-xs font-bold text-sky-800 hover:bg-sky-100"
              >
                Muat Foto Sampel Uji
              </button>
            </div>

            <div className="grid gap-4 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-xs font-semibold text-slate-700">
                  Alias Pseudonim (Bukan NIK Mentah)
                </label>
                <input
                  type="text"
                  required
                  value={displayAlias}
                  onChange={(e) => setDisplayAlias(e.target.value)}
                  placeholder="cth: Warga-Nusantara-01"
                  className="w-full rounded-xl border border-slate-300 bg-white px-3.5 py-2.5 text-xs text-slate-900 focus:border-emerald-600 focus:outline-none"
                />
              </div>

              <div>
                <label className="mb-1 block text-xs font-semibold text-slate-700">
                  Foto Wajah Enrolmen (JPEG/PNG)
                </label>
                <input
                  type="file"
                  accept="image/jpeg,image/png,image/webp"
                  onChange={(e) => setEnrollFile(e.target.files?.[0] ?? null)}
                  className="block w-full rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs text-slate-700 file:mr-2.5 file:rounded-lg file:border-0 file:bg-emerald-600 file:px-2.5 file:py-1 file:text-xs file:font-semibold file:text-white"
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
              <span className="font-mono text-[11px] text-slate-500">
                {enrollFile
                  ? `Berkas dipilih: ${enrollFile.name} (${(enrollFile.size / 1024).toFixed(1)} KB)`
                  : "Tidak ada foto mentah yang disimpan ke disk atau database."}
              </span>
              <button
                type="submit"
                disabled={enrolling}
                className="inline-flex items-center gap-2 rounded-xl bg-emerald-600 px-5 py-2.5 text-xs font-bold text-white shadow-sm transition hover:bg-emerald-700 disabled:opacity-50"
              >
                <Upload className="h-3.5 w-3.5" />
                <span>{enrolling ? "Menjalankan BCH Gen()..." : "Daftar & Bangkitkan DID"}</span>
              </button>
            </div>
          </form>

          {/* Enrolled DID Directory */}
          <div className="space-y-3 rounded-2xl border border-slate-200 bg-white p-6 shadow-sm">
            <h2 className="text-sm font-bold uppercase tracking-wider text-slate-800">
              Daftar Identitas DID Terdaftar ({identities.length})
            </h2>
            {identities.length === 0 ? (
              <p className="text-xs text-slate-500">Belum ada identitas terdaftar di basis data.</p>
            ) : (
              <div className="space-y-2">
                {identities.map((id) => {
                  const active = selectedIdentity?.did === id.did;
                  return (
                    <button
                      key={id.did}
                      type="button"
                      onClick={() => setSelectedDid(id.did)}
                      className={`w-full rounded-xl border p-3.5 text-left transition ${
                        active
                          ? "border-emerald-500 bg-emerald-50/70"
                          : "border-slate-200 bg-slate-50/50 hover:border-slate-400"
                      }`}
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="text-xs font-bold text-slate-900">{id.display_alias}</span>
                        <span
                          className={`rounded-full px-2 py-0.5 font-mono text-[10px] font-bold ${
                            id.revoked
                              ? "bg-red-100 text-red-800"
                              : "bg-emerald-100 text-emerald-800"
                          }`}
                        >
                          {id.revoked ? "REVOKED" : "AKTIF"}
                        </span>
                      </div>
                      <p className="mt-1 font-mono text-[11px] text-slate-600">{id.did}</p>
                    </button>
                  );
                })}
              </div>
            )}
          </div>

          {/* Token History */}
          {selectedIdentity && (
            <div className="space-y-3 rounded-2xl border border-slate-200 bg-white p-6 shadow-sm">
              <h2 className="text-sm font-bold uppercase tracking-wider text-slate-800">
                Riwayat One-Time ZKP Consent Token ({tokens.length})
              </h2>
              {tokens.length === 0 ? (
                <p className="text-xs text-slate-500">
                  Belum ada token ZKP untuk DID ini. Gunakan formulir di kartu Dompet Biometrik.
                </p>
              ) : (
                <div className="space-y-2">
                  {tokens.map((tok) => (
                    <div
                      key={tok.token_id}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-200 bg-slate-50/60 px-3.5 py-2.5 text-xs"
                    >
                      <div className="space-y-0.5">
                        <p className="font-mono text-[11px] font-semibold text-sky-800">
                          {tok.token_id}
                        </p>
                        <p className="text-[11px] text-slate-600">
                          Scope: <span className="font-semibold text-slate-900">{tok.scope}</span> ·
                          Sisa:{" "}
                          <span className="font-mono font-semibold text-emerald-700">
                            {formatRemaining(tok.expires_at)}
                          </span>
                        </p>
                      </div>
                      <span
                        className={`rounded-md px-2 py-0.5 font-mono text-[10px] font-bold ${
                          tok.used
                            ? "bg-slate-200 text-slate-600"
                            : "bg-emerald-100 text-emerald-800"
                        }`}
                      >
                        {tok.used ? "TERPAKAI" : "SIAP PAKAI"}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

"use client";

import { Suspense, useCallback, useEffect, useRef, useState } from "react";
import { useSearchParams } from "next/navigation";
import {
  CheckCircle2,
  Clock,
  FileText,
  Gavel,
  Hash,
  Lock,
  RefreshCw,
  Scale,
  ShieldAlert,
  ShieldCheck,
  Waves,
} from "lucide-react";
import { StatusBadge } from "@/components/StatusBadge";
import {
  executeCaseTakedown,
  listBlockedHashes,
  listSamanCases,
  resolveCounterNotice,
  submitCounterNotice,
} from "@/lib/api";
import type { BlockedHashRecord, TakedownCaseResponse } from "@/lib/types";

function formatCountdown(deadlineIso: string | null): { text: string; expired: boolean } {
  if (!deadlineIso) return { text: "--:--:--", expired: false };
  const diffSec = Math.floor((new Date(deadlineIso).getTime() - Date.now()) / 1000);
  if (diffSec <= 0) return { text: "00:00:00 (SLA TERLEWATI)", expired: true };
  const h = Math.floor(diffSec / 3600);
  const m = Math.floor((diffSec % 3600) / 60);
  const s = diffSec % 60;
  return {
    text: `${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`,
    expired: false,
  };
}

function statusPillClasses(status: TakedownCaseResponse["takedown_status"]): string {
  switch (status) {
    case "NOTIFIED":
      return "border-amber-300 bg-amber-100 text-amber-950";
    case "TAKEN_DOWN":
      return "border-red-300 bg-red-100 text-red-900";
    case "COUNTER_NOTICED":
      return "border-sky-300 bg-sky-100 text-sky-900";
    case "RESTORED":
      return "border-emerald-300 bg-emerald-100 text-emerald-900";
  }
}

function SamanDashboardInner() {
  const searchParams = useSearchParams();
  const initialCaseParam = searchParams.get("case");

  const [cases, setCases] = useState<TakedownCaseResponse[]>([]);
  const [blockedHashes, setBlockedHashes] = useState<BlockedHashRecord[]>([]);
  const [selectedCaseId, setSelectedCaseId] = useState<string>(initialCaseParam ?? "");
  const [activeTab, setActiveTab] = useState<"audit" | "counter_notice">("audit");

  // Counter-notice form
  const [cnReason, setCnReason] = useState(
    "Saya mengajukan keberatan resmi bahwa konten ini merupakan karya parodi/edukasi dan meminta peninjauan ulang bukti dalam 1 x 24 jam."
  );
  const [cnEvidenceUrl, setCnEvidenceUrl] = useState("https://bukti-pembanding.example.id/doc-01");
  const [reviewerNote, setReviewerNote] = useState(
    "Hasil verifikasi ulang bukti ganda dan klarifikasi pengunggah telah dicatat."
  );
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<{ type: "ok" | "err"; text: string } | null>(null);
  const [, setTick] = useState(0);
  const initialCaseAppliedRef = useRef(false);

  const selectedCase = cases.find((c) => c.case_id === selectedCaseId) ?? cases[0] ?? null;

  const refreshData = useCallback(async () => {
    try {
      const [caseList, hashList] = await Promise.all([listSamanCases(), listBlockedHashes()]);
      setCases(caseList);
      setBlockedHashes(hashList);
      setSelectedCaseId((prev) => {
        if (
          !initialCaseAppliedRef.current &&
          initialCaseParam &&
          caseList.some((c) => c.case_id === initialCaseParam)
        ) {
          initialCaseAppliedRef.current = true;
          return initialCaseParam;
        }
        if (prev && caseList.some((c) => c.case_id === prev)) {
          return prev;
        }
        return caseList[0]?.case_id ?? "";
      });
    } catch (err) {
      setFeedback({ type: "err", text: err instanceof Error ? err.message : "Gagal memuat data SAMAN." });
    }
  }, [initialCaseParam]);

  useEffect(() => {
    void refreshData();
  }, [refreshData]);

  useEffect(() => {
    const timer = setInterval(() => setTick((t) => t + 1), 1000);
    return () => clearInterval(timer);
  }, []);

  async function handleExecuteTakedown() {
    if (!selectedCase) return;
    setBusy(true);
    setFeedback(null);
    try {
      const updated = await executeCaseTakedown(selectedCase.case_id);
      setCases((prev) => prev.map((c) => (c.case_id === updated.case_id ? updated : c)));
      setBlockedHashes(await listBlockedHashes());
      setFeedback({
        type: "ok",
        text: "Rapid-Takedown dieksekusi! Hash SHA-256 & pHash telah dicatat di blocked_hashes untuk memblokir salinan identik.",
      });
    } catch (err) {
      setFeedback({ type: "err", text: err instanceof Error ? err.message : "Takedown gagal." });
    } finally {
      setBusy(false);
    }
  }

  async function handleSubmitCounterNotice(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedCase) return;
    setBusy(true);
    setFeedback(null);
    try {
      const updated = await submitCounterNotice(selectedCase.case_id, cnReason, cnEvidenceUrl);
      setCases((prev) => prev.map((c) => (c.case_id === updated.case_id ? updated : c)));
      setFeedback({
        type: "ok",
        text: "Counter-Notice resmi tercatat! Tenggat putusan konstitusional ditetapkan maksimal 1 × 24 jam.",
      });
    } catch (err) {
      setFeedback({
        type: "err",
        text: err instanceof Error ? err.message : "Gagal mengirim Counter-Notice.",
      });
    } finally {
      setBusy(false);
    }
  }

  async function handleResolveCounterNotice(decision: "RESTORE" | "UPHOLD_TAKEDOWN") {
    if (!selectedCase) return;
    setBusy(true);
    setFeedback(null);
    try {
      const updated = await resolveCounterNotice(
        selectedCase.case_id,
        decision,
        reviewerNote.trim() || undefined
      );
      setCases((prev) => prev.map((c) => (c.case_id === updated.case_id ? updated : c)));
      setBlockedHashes(await listBlockedHashes());
      setFeedback({
        type: "ok",
        text:
          decision === "RESTORE"
            ? "Konten dipulihkan (RESTORED) dan blokir hash dari kasus ini dicabut."
            : "Takedown dipertahankan (UPHOLD_TAKEDOWN) dan blokir hash deduplikasi tetap aktif.",
      });
    } catch (err) {
      setFeedback({
        type: "err",
        text: err instanceof Error ? err.message : "Gagal memutus Counter-Notice.",
      });
    } finally {
      setBusy(false);
    }
  }

  const slaCountdown = selectedCase ? formatCountdown(selectedCase.sla_deadline) : null;
  const cnCountdown = selectedCase?.counter_notice_deadline
    ? formatCountdown(selectedCase.counter_notice_deadline)
    : null;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <span className="font-mono text-[11px] font-bold uppercase tracking-widest text-red-700">
            Layar 3 · Pilar 3 · Putusan MK Nomor 311/PUU-XXIV/2026
          </span>
          <h1 className="text-2xl font-extrabold text-slate-900">
            Dashboard Audit SAMAN 2.0
          </h1>
          <p className="text-xs text-slate-600">
            Dual Linked Evidence Paths (Jalur 1 vs Jalur 2), Pratinjau Berita Acara Alasan Hukum
            Digital, Eksekusi Rapid-Takedown + Blokir Salinan Identik, &amp; Counter-Notice 1 × 24 Jam.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void refreshData()}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-700 shadow-sm transition hover:bg-slate-50"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          Segarkan Antrean
        </button>
      </div>

      {/* Telemetry Strip */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
          <p className="text-[11px] font-semibold text-slate-500">Total Kasus Antrean</p>
          <p className="mt-1 font-mono text-2xl font-extrabold text-slate-900">{cases.length}</p>
        </div>
        <div className="rounded-xl border border-amber-200 bg-amber-50/70 p-4 shadow-sm">
          <p className="text-[11px] font-semibold text-amber-900">Notified (MK 311 Terbit)</p>
          <p className="mt-1 font-mono text-2xl font-extrabold text-amber-800">
            {cases.filter((c) => c.takedown_status === "NOTIFIED").length}
          </p>
        </div>
        <div className="rounded-xl border border-red-200 bg-red-50/70 p-4 shadow-sm">
          <p className="text-[11px] font-semibold text-red-900">Taken Down Aktif</p>
          <p className="mt-1 font-mono text-2xl font-extrabold text-red-700">
            {cases.filter((c) => c.takedown_status === "TAKEN_DOWN").length}
          </p>
        </div>
        <div className="rounded-xl border border-sky-200 bg-sky-50/70 p-4 shadow-sm">
          <p className="text-[11px] font-semibold text-sky-900">Hash Terblokir (Deduplikasi)</p>
          <p className="mt-1 font-mono text-2xl font-extrabold text-sky-800">
            {blockedHashes.length}
          </p>
        </div>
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

      {/* Main Split View: Queue (left 4 cols) + Audit Workbench (right 8 cols) */}
      <div className="grid gap-6 lg:grid-cols-12">
        {/* Case Queue */}
        <div className="space-y-3 lg:col-span-4">
          <h2 className="text-xs font-bold uppercase tracking-wider text-slate-700">
            Antrean Kasus &amp; Timer SLA ({cases.length})
          </h2>
          {cases.length === 0 ? (
            <div className="rounded-2xl border border-dashed border-slate-300 bg-white p-6 text-center text-xs text-slate-500">
              Belum ada kasus SAMAN 2.0. Uji sampel{" "}
              <code className="rounded bg-red-50 px-1 font-mono text-red-700">
                03_deepfake_unauth.jpg
              </code>{" "}
              atau{" "}
              <code className="rounded bg-red-50 px-1 font-mono text-red-700">
                04_deepfake_stripped.jpg
              </code>{" "}
              di Feed PSE.
            </div>
          ) : (
            <div className="space-y-2.5">
              {cases.map((c) => {
                const active = selectedCase?.case_id === c.case_id;
                const cd = formatCountdown(c.sla_deadline);
                return (
                  <button
                    key={c.case_id}
                    type="button"
                    onClick={() => setSelectedCaseId(c.case_id)}
                    className={`w-full rounded-2xl border p-4 text-left transition ${
                      active
                        ? "border-red-500 bg-red-50/70 shadow-sm"
                        : "border-slate-200 bg-white hover:border-slate-400"
                    }`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span
                        className={`rounded-full border px-2 py-0.5 font-mono text-[10px] font-bold ${statusPillClasses(
                          c.takedown_status
                        )}`}
                      >
                        {c.takedown_status}
                      </span>
                      {c.takedown_status === "TAKEN_DOWN" ? (
                        <span className="inline-flex items-center gap-1 font-mono text-[10px] font-bold text-slate-600">
                          <CheckCircle2 className="h-3 w-3 text-emerald-700" />
                          SLA Selesai (Takedown)
                        </span>
                      ) : c.takedown_status === "RESTORED" ? (
                        <span className="inline-flex items-center gap-1 font-mono text-[10px] font-bold text-emerald-700">
                          <CheckCircle2 className="h-3 w-3" />
                          Selesai (Dipulihkan)
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 font-mono text-[10px] font-bold text-red-700">
                          <Clock className="h-3 w-3" />
                          SLA {c.sla_hours}j · {cd.text}
                        </span>
                      )}
                    </div>

                    <p className="mt-2 truncate text-xs font-bold text-slate-900">
                      {c.filename ?? c.audit_id}
                    </p>
                    <p className="font-mono text-[11px] text-slate-500">
                      {c.uploader_handle} · {c.reporter_type} · {c.category}
                    </p>

                    <div className="mt-2 flex items-center justify-between font-mono text-[10px]">
                      <span className="text-slate-400">ID: {c.case_id.slice(0, 12)}...</span>
                      {c.hash_blocked && (
                        <span className="font-bold text-red-700">● HASH DIBLOKIR</span>
                      )}
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </div>

        {/* Case Detail Workbench */}
        <div className="lg:col-span-8">
          {!selectedCase ? (
            <div className="rounded-2xl border border-slate-200 bg-white p-10 text-center text-xs text-slate-500">
              Pilih kasus di sebelah kiri untuk menginspeksi Dual Linked Evidence Paths &amp; Berita
              Acara MK 311.
            </div>
          ) : (
            <div className="space-y-5 rounded-2xl border border-slate-200 bg-white p-6 shadow-sm">
              {/* Case Header + SLA Countdown */}
              <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-200 pb-4">
                <div className="space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2">
                    {selectedCase.status_color && (
                      <StatusBadge
                        color={selectedCase.status_color}
                        quarantined={selectedCase.takedown_status !== "RESTORED"}
                        compact
                      />
                    )}
                    <span
                      className={`rounded-full border px-2.5 py-0.5 font-mono text-[11px] font-bold ${statusPillClasses(
                        selectedCase.takedown_status
                      )}`}
                    >
                      {selectedCase.takedown_status}
                    </span>
                    <span className="rounded-md border border-slate-200 bg-slate-100 px-2 py-0.5 font-mono text-[10px] font-semibold text-slate-700">
                      {selectedCase.category}
                    </span>
                  </div>
                  <h2 className="text-lg font-extrabold text-slate-900">
                    {selectedCase.filename} ·{" "}
                    <span className="text-slate-600">{selectedCase.uploader_handle}</span>
                  </h2>
                  <p className="font-mono text-[11px] text-slate-500">
                    Case ID: {selectedCase.case_id} · audit_latency_ms:{" "}
                    <span className="font-bold text-emerald-700">
                      {(selectedCase.audit_latency_ms ?? 0).toFixed(1)} ms
                    </span>
                  </p>
                </div>

                {/* Live SLA Countdown / Resolution Status Card */}
                {selectedCase.takedown_status === "TAKEN_DOWN" ||
                selectedCase.takedown_status === "RESTORED" ? (
                  <div className="rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-right">
                    <div className="flex items-center justify-end gap-1.5 text-[10px] font-bold uppercase tracking-wider text-emerald-800">
                      <CheckCircle2 className="h-3.5 w-3.5" />
                      Status SLA ({selectedCase.sla_hours} Jam)
                    </div>
                    <p className="mt-0.5 font-mono text-base font-extrabold text-emerald-800">
                      {selectedCase.takedown_status === "TAKEN_DOWN"
                        ? "SELESAI · TAKEN DOWN"
                        : "SELESAI · RESTORED"}
                    </p>
                    <p className="font-mono text-[10px] text-emerald-800/80">
                      Batas awal: {new Date(selectedCase.sla_deadline).toLocaleString("id-ID")}
                    </p>
                  </div>
                ) : (
                  <div className="rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-right">
                    <div className="flex items-center justify-end gap-1.5 text-[10px] font-bold uppercase tracking-wider text-red-800">
                      <Clock className="h-3.5 w-3.5" />
                      Countdown SLA ({selectedCase.sla_hours} Jam)
                    </div>
                    <p className="mt-0.5 font-mono text-xl font-extrabold text-red-700">
                      {slaCountdown?.text}
                    </p>
                    <p className="font-mono text-[10px] text-red-800/80">
                      Batas: {new Date(selectedCase.sla_deadline).toLocaleString("id-ID")}
                    </p>
                  </div>
                )}
              </div>

              {/* Tabs + Primary Rapid-Takedown CTA */}
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="inline-flex rounded-xl border border-slate-200 bg-slate-100 p-1">
                  <button
                    type="button"
                    onClick={() => setActiveTab("audit")}
                    className={`rounded-lg px-3.5 py-1.5 text-xs font-bold transition ${
                      activeTab === "audit"
                        ? "bg-white text-slate-900 shadow-sm"
                        : "text-slate-600 hover:text-slate-900"
                    }`}
                  >
                    Dual Evidence &amp; Berita Acara MK 311
                  </button>
                  <button
                    type="button"
                    onClick={() => setActiveTab("counter_notice")}
                    className={`rounded-lg px-3.5 py-1.5 text-xs font-bold transition ${
                      activeTab === "counter_notice"
                        ? "bg-sky-600 text-white shadow-sm"
                        : "text-slate-600 hover:text-slate-900"
                    }`}
                  >
                    Counter-Notice (1 × 24 Jam)
                  </button>
                </div>

                <button
                  type="button"
                  disabled={busy || selectedCase.takedown_status === "TAKEN_DOWN"}
                  onClick={() => void handleExecuteTakedown()}
                  className="inline-flex items-center gap-2 rounded-xl bg-red-600 px-4 py-2 text-xs font-bold text-white shadow-sm transition hover:bg-red-700 disabled:cursor-not-allowed disabled:opacity-45"
                >
                  <Gavel className="h-3.5 w-3.5" />
                  <span>
                    {selectedCase.takedown_status === "TAKEN_DOWN"
                      ? "Takedown & Blokir Hash Aktif"
                      : "Eksekusi Rapid-Takedown & Blokir Salinan Identik"}
                  </span>
                </button>
              </div>

              {activeTab === "audit" ? (
                <div className="space-y-5">
                  {/* Side-by-side Dual Linked Evidence Paths */}
                  <div className="grid gap-4 md:grid-cols-2">
                    {/* Path 1 */}
                    <div className="space-y-2.5 rounded-xl border border-sky-200 bg-sky-50/40 p-4">
                      <div className="flex items-center justify-between">
                        <h3 className="flex items-center gap-1.5 text-xs font-bold uppercase tracking-wider text-sky-900">
                          <Lock className="h-3.5 w-3.5 text-sky-700" />
                          Path 1 · C2PA / Soft-Binding
                        </h3>
                        <span className="font-mono text-[10px] font-semibold text-slate-600">
                          {(selectedCase.path1_c2pa_json?.path1_latency_ms ?? 0).toFixed(1)} ms
                        </span>
                      </div>
                      <dl className="space-y-1.5 text-xs">
                        <div className="flex justify-between gap-2">
                          <dt className="text-slate-600">JUMBF C2PA</dt>
                          <dd className="font-mono font-semibold text-slate-900">
                            {selectedCase.path1_c2pa_json?.jumbf_present
                              ? "Utuh"
                              : "Terlucuti / Absen"}
                          </dd>
                        </div>
                        {(selectedCase.path1_c2pa_json?.cert_issuer ||
                          selectedCase.path1_c2pa_json?.cert_subject) && (
                          <div className="flex justify-between gap-2">
                            <dt className="text-slate-600">Penerbit</dt>
                            <dd className="truncate font-mono font-semibold text-sky-900">
                              {selectedCase.path1_c2pa_json?.cert_issuer ??
                                selectedCase.path1_c2pa_json?.cert_subject}
                            </dd>
                          </div>
                        )}
                        <div className="flex justify-between gap-2">
                          <dt className="text-slate-600">trainedAlgorithmicMedia</dt>
                          <dd
                            className={`font-mono font-bold ${
                              selectedCase.path1_c2pa_json?.trained_algorithmic_media === true
                                ? "text-red-700"
                                : "text-slate-600"
                            }`}
                          >
                            {selectedCase.path1_c2pa_json?.trained_algorithmic_media === true
                              ? "TRUE (Konten AI)"
                              : selectedCase.path1_c2pa_json?.trained_algorithmic_media === false
                                ? "FALSE (Organik)"
                                : "N/A (Non-C2PA)"}
                          </dd>
                        </div>
                        <div className="flex justify-between">
                          <dt className="text-slate-600">cawg.identity ZKP</dt>
                          <dd className="font-mono font-semibold text-slate-900">
                            {selectedCase.path1_c2pa_json?.cawg_identity_valid
                              ? "VALID"
                              : "TIDAK SAH / ABSEN"}
                          </dd>
                        </div>
                        <div className="flex justify-between">
                          <dt className="text-slate-600">Pemulihan TrustMark</dt>
                          <dd className="font-mono font-bold text-amber-800">
                            {selectedCase.path1_c2pa_json?.soft_binding_recovered
                              ? "PULIH (/matches/byContent)"
                              : selectedCase.path1_c2pa_json?.soft_binding_detected
                                ? "Terdeteksi"
                                : "Tidak Ada"}
                          </dd>
                        </div>
                        <div className="flex justify-between">
                          <dt className="text-slate-600">Hash Terblokir Match</dt>
                          <dd className="font-mono font-semibold text-slate-900">
                            {selectedCase.path1_c2pa_json?.blocked_hash_match
                              ? `YA (${selectedCase.path1_c2pa_json.blocked_hash_match_type})`
                              : "Tidak"}
                          </dd>
                        </div>
                      </dl>
                    </div>

                    {/* Path 2 */}
                    <div className="space-y-2.5 rounded-xl border border-indigo-200 bg-indigo-50/40 p-4">
                      <div className="flex items-center justify-between">
                        <h3 className="flex items-center gap-1.5 text-xs font-bold uppercase tracking-wider text-indigo-900">
                          <Waves className="h-3.5 w-3.5 text-indigo-700" />
                          Path 2 · Forensik Sinyal
                        </h3>
                        <span className="font-mono text-[10px] font-semibold text-slate-600">
                          {(selectedCase.path2_forensics_json?.path2_latency_ms ?? 0).toFixed(1)} ms
                          {" · "}total {(selectedCase.audit_latency_ms ?? 0).toFixed(1)} ms
                        </span>
                      </div>
                      <dl className="space-y-1.5 text-xs">
                        <div className="flex justify-between">
                          <dt className="text-slate-600">Skor Forensik Gabungan</dt>
                          <dd className="font-mono font-extrabold text-indigo-900">
                            {(
                              (selectedCase.path2_forensics_json?.forensic_fake_score ?? 0) * 100
                            ).toFixed(2)}
                            %
                          </dd>
                        </div>
                        <div className="flex justify-between">
                          <dt className="text-slate-600">Anomali Spektral FFT</dt>
                          <dd className="font-mono font-semibold text-slate-900">
                            {(
                              (selectedCase.path2_forensics_json?.fft_high_freq_anomaly ?? 0) * 100
                            ).toFixed(1)}
                            %
                          </dd>
                        </div>
                        <div className="flex justify-between">
                          <dt className="text-slate-600">Anomali Blok DCT 8x8</dt>
                          <dd className="font-mono font-semibold text-slate-900">
                            {(
                              (selectedCase.path2_forensics_json?.dct_block_anomaly ?? 0) * 100
                            ).toFixed(1)}
                            %
                          </dd>
                        </div>
                        <div className="flex justify-between">
                          <dt className="text-slate-600">Noise / Neural SwinV2+SRM</dt>
                          <dd className="font-mono font-semibold text-slate-900">
                            {(
                              (selectedCase.path2_forensics_json?.noise_residual_anomaly ?? 0) * 100
                            ).toFixed(1)}
                            % /{" "}
                            {(
                              (selectedCase.path2_forensics_json?.neural_artifact_score ?? 0) * 100
                            ).toFixed(1)}
                            %
                          </dd>
                        </div>
                        <div className="flex justify-between">
                          <dt className="text-slate-600">Regeneration Attack</dt>
                          <dd className="font-mono font-semibold text-slate-900">
                            {selectedCase.path2_forensics_json?.regeneration_attack_suspected
                              ? "TERINDIKASI"
                              : "Tidak"}
                          </dd>
                        </div>
                      </dl>
                    </div>
                  </div>

                  {/* Hash Deduplication Status */}
                  <div
                    className={`flex flex-wrap items-center justify-between gap-3 rounded-xl border p-4 text-xs ${
                      selectedCase.hash_blocked
                        ? "border-red-300 bg-red-50 text-red-950"
                        : "border-slate-200 bg-slate-50 text-slate-700"
                    }`}
                  >
                    <div className="space-y-1">
                      <div className="flex items-center gap-1.5 font-bold">
                        <Hash className="h-4 w-4 text-red-700" />
                        <span>
                          Status Blokir Salinan Identik:{" "}
                          {selectedCase.hash_blocked ? "AKTIF DI BLOCKED_HASHES" : "BELUM DIBLOKIR"}
                        </span>
                      </div>
                      <p className="break-all font-mono text-[11px] text-slate-600">
                        SHA-256: {selectedCase.file_sha256} · pHash: {selectedCase.perceptual_hash}
                      </p>
                    </div>
                    {selectedCase.hash_blocked ? (
                      <span className="inline-flex items-center gap-1 rounded-full bg-red-600 px-3 py-1 font-mono text-[10px] font-bold text-white">
                        <CheckCircle2 className="h-3.5 w-3.5" />
                        DEDUPLIKASI AKTIF
                      </span>
                    ) : (
                      <span className="font-mono text-[10px] font-semibold text-amber-800">
                        Klik Eksekusi Rapid-Takedown untuk memblokir hash
                      </span>
                    )}
                  </div>

                  {/* Berita Acara Notifikasi Alasan Hukum Digital (Putusan MK 311) */}
                  <div className="space-y-3 rounded-2xl border border-amber-300 bg-amber-50/50 p-5">
                    <div className="flex flex-wrap items-center justify-between gap-2 border-b border-amber-200 pb-3">
                      <div className="flex items-center gap-2">
                        <FileText className="h-4 w-4 text-amber-800" />
                        <div>
                          <h3 className="text-xs font-extrabold uppercase tracking-wider text-amber-950">
                            Berita Acara Notifikasi Alasan Hukum Digital
                          </h3>
                          <p className="font-mono text-[10px] text-amber-900">
                            {selectedCase.mk311_notice_json.constitutional_reference} ·{" "}
                            {selectedCase.mk311_notice_json.notice_id}
                          </p>
                        </div>
                      </div>
                      <span className="rounded-md border border-emerald-300 bg-emerald-50 px-2.5 py-1 font-mono text-[10px] font-bold text-emerald-900">
                        Stempel Waktu Kirim:{" "}
                        {new Date(selectedCase.notice_sent_at).toLocaleString("id-ID")}
                      </span>
                    </div>

                    <div className="grid gap-2 text-xs sm:grid-cols-2">
                      <div className="rounded-lg border border-slate-200 bg-white p-3">
                        <span className="text-[10px] font-bold uppercase text-slate-500">
                          Penerima Simultan #1 (PSE)
                        </span>
                        <p className="mt-0.5 font-semibold text-slate-900">
                          {selectedCase.mk311_notice_json.simultaneous_recipients.pse_operator}
                        </p>
                      </div>
                      <div className="rounded-lg border border-slate-200 bg-white p-3">
                        <span className="text-[10px] font-bold uppercase text-slate-500">
                          Penerima Simultan #2 (Pengunggah)
                        </span>
                        <p className="mt-0.5 font-mono font-bold text-red-800">
                          {selectedCase.mk311_notice_json.simultaneous_recipients.uploader}
                        </p>
                      </div>
                    </div>

                    <div className="space-y-1.5 text-xs leading-relaxed text-slate-800">
                      <p className="font-bold text-slate-900">Uraian Alasan Hukum Tertulis:</p>
                      <p className="rounded-lg border border-slate-200 bg-white p-3 text-[12px] text-slate-800">
                        {selectedCase.mk311_notice_json.written_legal_reasoning_id}
                      </p>
                    </div>

                    <div className="grid gap-2 text-[11px] sm:grid-cols-2">
                      <div className="rounded-lg border border-slate-200 bg-white p-2.5 text-slate-700">
                        <span className="font-bold text-sky-800">Ringkasan Path 1: </span>
                        {selectedCase.mk311_notice_json.path1_forensic_summary}
                      </div>
                      <div className="rounded-lg border border-slate-200 bg-white p-2.5 text-slate-700">
                        <span className="font-bold text-indigo-800">Ringkasan Path 2: </span>
                        {selectedCase.mk311_notice_json.path2_forensic_summary}
                      </div>
                    </div>

                    <div className="space-y-1 text-[11px] text-slate-700">
                      <p className="font-bold text-slate-900">Dasar Hukum:</p>
                      <ul className="list-disc space-y-0.5 pl-4">
                        {selectedCase.mk311_notice_json.legal_basis.map((item, i) => (
                          <li key={i}>{item}</li>
                        ))}
                      </ul>
                    </div>

                    <p className="rounded-lg border border-sky-200 bg-sky-50 p-2.5 text-[11px] text-sky-950">
                      <strong>Hak Keberatan (Counter-Notice):</strong>{" "}
                      {selectedCase.mk311_notice_json.counter_notice_rights}
                    </p>
                  </div>
                </div>
              ) : (
                /* Counter-Notice 1 x 24 Hour Tab */
                <div className="space-y-5">
                  <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-sky-200 bg-sky-50 p-4">
                    <div className="space-y-1">
                      <h3 className="flex items-center gap-1.5 text-xs font-bold text-sky-950">
                        <Scale className="h-4 w-4 text-sky-700" />
                        Kanal Keberatan (Counter-Notice) · SLA Putusan Maksimal 1 × 24 Jam
                      </h3>
                      <p className="text-xs text-sky-900/80">
                        Menjamin hak uji banding pengunggah sesuai prinsip due process Putusan MK
                        Nomor 311/PUU-XXIV/2026.
                      </p>
                    </div>
                    {cnCountdown && (
                      <div
                        className={`rounded-lg border px-3 py-2 text-right shadow-sm ${
                          selectedCase.takedown_status === "COUNTER_NOTICED"
                            ? "border-sky-300 bg-white"
                            : "border-emerald-300 bg-emerald-50"
                        }`}
                      >
                        <p className="text-[10px] font-bold text-sky-800">
                          {selectedCase.takedown_status === "COUNTER_NOTICED"
                            ? "Sisa SLA 24 Jam"
                            : "Status Adjudikasi 24 Jam"}
                        </p>
                        <p className="font-mono text-base font-extrabold text-slate-900">
                          {selectedCase.takedown_status === "COUNTER_NOTICED"
                            ? cnCountdown.text
                            : selectedCase.takedown_status === "RESTORED"
                              ? "DIPUTUS · RESTORED"
                              : "DIPUTUS · UPHOLD"}
                        </p>
                      </div>
                    )}
                  </div>

                  {/* Submit Counter-Notice Form */}
                  <form
                    onSubmit={(e) => void handleSubmitCounterNotice(e)}
                    className="space-y-3 rounded-xl border border-slate-200 bg-slate-50/70 p-4"
                  >
                    <h4 className="text-xs font-bold text-slate-900">
                      1. Pengajuan Keberatan Pengunggah ({selectedCase.uploader_handle})
                    </h4>
                    <div>
                      <label className="mb-1 block text-[11px] font-semibold text-slate-600">
                        Alasan Keberatan &amp; Klarifikasi Kontekstual
                      </label>
                      <textarea
                        rows={3}
                        required
                        minLength={10}
                        value={cnReason}
                        onChange={(e) => setCnReason(e.target.value)}
                        className="w-full rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 focus:border-sky-600 focus:outline-none"
                      />
                    </div>
                    <div>
                      <label className="mb-1 block text-[11px] font-semibold text-slate-600">
                        Tautan Bukti Pembanding / Izin Tertulis (Opsional)
                      </label>
                      <input
                        type="url"
                        value={cnEvidenceUrl}
                        onChange={(e) => setCnEvidenceUrl(e.target.value)}
                        className="w-full rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 focus:border-sky-600 focus:outline-none"
                      />
                    </div>
                    <button
                      type="submit"
                      disabled={busy}
                      className="rounded-xl bg-sky-600 px-4 py-2 text-xs font-bold text-white shadow-sm transition hover:bg-sky-700 disabled:opacity-40"
                    >
                      Ajukan Counter-Notice (Mulai Timer 1 × 24 Jam)
                    </button>
                  </form>

                  {/* Active Counter-Notice Adjudication Panel */}
                  {selectedCase.counter_notice_reason && (
                    <div className="space-y-3 rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
                      <h4 className="text-xs font-bold text-slate-900">
                        2. Panel Adjudikasi Auditor SAMAN 2.0
                      </h4>
                      <div className="whitespace-pre-wrap rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs text-slate-800">
                        {selectedCase.counter_notice_reason}
                      </div>
                      <div>
                        <label className="mb-1 block text-[11px] font-semibold text-slate-600">
                          Catatan Pertimbangan Auditor SAMAN 2.0
                        </label>
                        <input
                          type="text"
                          value={reviewerNote}
                          onChange={(e) => setReviewerNote(e.target.value)}
                          placeholder="cth: Bukti izin tertulis valid, konten dipulihkan."
                          className="w-full rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 focus:border-emerald-600 focus:outline-none"
                        />
                      </div>
                      <div className="flex flex-wrap gap-3">
                        <button
                          type="button"
                          disabled={busy || selectedCase.takedown_status === "RESTORED"}
                          onClick={() => void handleResolveCounterNotice("RESTORE")}
                          className="inline-flex items-center gap-1.5 rounded-xl bg-emerald-600 px-4 py-2 text-xs font-bold text-white shadow-sm transition hover:bg-emerald-700 disabled:cursor-not-allowed disabled:opacity-40"
                        >
                          <ShieldCheck className="h-3.5 w-3.5" />
                          {selectedCase.takedown_status === "RESTORED"
                            ? "Konten Telah Dipulihkan (RESTORED)"
                            : "Pulihkan Konten & Cabut Blokir Hash (RESTORE)"}
                        </button>
                        <button
                          type="button"
                          disabled={busy || selectedCase.takedown_status === "TAKEN_DOWN"}
                          onClick={() => void handleResolveCounterNotice("UPHOLD_TAKEDOWN")}
                          className="inline-flex items-center gap-1.5 rounded-xl border border-red-300 bg-red-50 px-4 py-2 text-xs font-bold text-red-900 transition hover:bg-red-100 disabled:cursor-not-allowed disabled:opacity-40"
                        >
                          <ShieldAlert className="h-3.5 w-3.5 text-red-700" />
                          Tolak Keberatan &amp; Pertahankan Takedown
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

export default function SamanPage() {
  return (
    <Suspense
      fallback={
        <div className="rounded-2xl border border-slate-200 bg-white p-8 text-center text-xs text-slate-500">
          Memuat Dashboard Audit SAMAN 2.0...
        </div>
      }
    >
      <SamanDashboardInner />
    </Suspense>
  );
}

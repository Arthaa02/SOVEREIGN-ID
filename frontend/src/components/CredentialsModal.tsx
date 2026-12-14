"use client";

import Link from "next/link";
import {
  Activity,
  CheckCircle2,
  Clock,
  Fingerprint,
  Info,
  Lock,
  ShieldAlert,
  Sparkles,
  Waves,
  X,
  XCircle,
} from "lucide-react";
import type { AuditStatusColor, MediaAuditResponse } from "@/lib/types";
import { StatusBadge } from "./StatusBadge";

interface CredentialsModalProps {
  audit: MediaAuditResponse | null;
  onClose: () => void;
}

const COLOR_MEANING: Record<
  AuditStatusColor,
  { title: string; body: string; boxClasses: string }
> = {
  GREEN: {
    title: "Makna Lencana Hijau — Organik / Asli Terverifikasi",
    body: "Media memiliki tanda tangan kriptografis C2PA JUMBF utuh dari perangkat perekam tepercaya (rantai X.509 & TSA valid, bukan hasil AI generatif) DAN skor anomali forensik sinyal Jalur 2 rendah (< 50%). Lolos distribusi normal.",
    boxClasses: "border-emerald-200 bg-emerald-50 text-emerald-950",
  },
  YELLOW: {
    title: "Makna Lencana Kuning — Tidak Dapat Terdeteksi (Prinsip Zero-Trust)",
    body: "Tidak ditemukan manifes C2PA organik yang utuh maupun sinyal pemulihan AI tanpa izin (misalnya foto kamera lama pra-C2PA atau metadata dihapus) DAN skor forensik sinyal di zona ragu (< 75%). Sesuai prinsip Zero-Trust, penghapusan metadata tidak pernah menghasilkan Hijau.",
    boxClasses: "border-amber-200 bg-amber-50 text-amber-950",
  },
  RED: {
    title: "Makna Lencana Merah — Terdeteksi Deepfake (Karantina Otomatis)",
    body: "Teridentifikasi sebagai konten sintetis AI tanpa otorisasi ZKP cawg.identity yang sah (utuh ataupun dipulihkan via TrustMark setelah metadata dilucuti), cocok dengan daftar hash terblokir, atau skor forensik sinyal tinggi (≥ 75%). Otomatis dikarantina beserta Berita Acara MK 311 & SLA 4 jam.",
    boxClasses: "border-red-200 bg-red-50 text-red-950",
  },
};

function BoolRow({
  label,
  value,
  trueText = "Valid / Ada",
  falseText = "Tidak Ada / Gagal",
  invertDanger = false,
}: {
  label: string;
  value: boolean | null;
  trueText?: string;
  falseText?: string;
  invertDanger?: boolean;
}) {
  const isNull = value === null;
  const good = invertDanger ? value === false : value === true;
  return (
    <div className="flex items-center justify-between gap-2 border-b border-slate-100 py-2 text-xs last:border-0">
      <span className="text-slate-600">{label}</span>
      {isNull ? (
        <span className="font-mono text-slate-500">Tidak Diketahui (N/A)</span>
      ) : (
        <span
          className={`inline-flex items-center gap-1 font-mono font-semibold ${
            good ? "text-emerald-700" : "text-red-700"
          }`}
        >
          {good ? <CheckCircle2 className="h-3.5 w-3.5" /> : <XCircle className="h-3.5 w-3.5" />}
          {value ? trueText : falseText}
        </span>
      )}
    </div>
  );
}

function MeterBar({ label, value }: { label: string; value: number }) {
  const pct = Math.round(Math.max(0, Math.min(1, value)) * 100);
  const barColor =
    value >= 0.75 ? "bg-red-600" : value >= 0.5 ? "bg-amber-500" : "bg-emerald-600";
  return (
    <div className="space-y-1">
      <div className="flex justify-between text-[11px]">
        <span className="font-medium text-slate-700">{label}</span>
        <span className="font-mono font-semibold text-slate-900">{(value * 100).toFixed(1)}%</span>
      </div>
      <div className="h-2 w-full overflow-hidden rounded-full bg-slate-200">
        <div
          className={`h-full rounded-full transition-all ${barColor}`}
          style={{ width: `${pct}%` }}
        />
      </div>
    </div>
  );
}

export function CredentialsModal({ audit, onClose }: CredentialsModalProps) {
  if (!audit) return null;
  const p1 = audit.path1_c2pa_json;
  const p2 = audit.path2_forensics_json;
  const meaning = COLOR_MEANING[audit.status_color];

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-label="Content Credentials Provenance Modal"
    >
      <div className="max-h-[90vh] w-full max-w-3xl overflow-y-auto rounded-2xl border border-slate-200 bg-white shadow-2xl">
        {/* Header */}
        <div className="sticky top-0 z-10 flex items-start justify-between gap-4 border-b border-slate-200 bg-white/95 px-6 py-4 backdrop-blur">
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <span className="inline-flex h-6 w-6 items-center justify-center rounded-full border border-slate-900 bg-slate-900 font-mono text-[11px] font-bold text-white">
                cr
              </span>
              <h2 className="text-base font-bold text-slate-900">
                Content Credentials &amp; Audit Bukti Ganda
              </h2>
              <StatusBadge color={audit.status_color} compact />
            </div>
            <p className="font-mono text-[11px] text-slate-500">
              {audit.filename} · {audit.uploader_handle} · Latensi Paralel:{" "}
              <span className="font-semibold text-emerald-700">
                {audit.audit_latency_ms.toFixed(1)} ms
              </span>
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-slate-200 p-1.5 text-slate-500 transition hover:bg-slate-100 hover:text-slate-900"
            aria-label="Tutup modal"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="space-y-5 p-6">
          {/* Penjelasan Singkat Makna Warna */}
          <div className={`rounded-xl border p-4 ${meaning.boxClasses}`}>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 text-xs font-bold">
                <Info className="h-4 w-4 shrink-0" />
                <span>{meaning.title}</span>
              </div>
              <div className="flex gap-1.5 font-mono text-[10px]">
                <span className="rounded border border-sky-200 bg-white/80 px-2 py-0.5 font-semibold text-sky-800">
                  {p1.psre_mode}
                </span>
                <span className="rounded border border-indigo-200 bg-white/80 px-2 py-0.5 font-semibold text-indigo-800">
                  {p1.tsa_mode}
                </span>
              </div>
            </div>
            <p className="mt-1.5 text-xs leading-relaxed opacity-90">{meaning.body}</p>
            {audit.decision_rationale && (
              <p className="mt-2 border-t border-black/10 pt-2 text-[11px] font-medium">
                Dasar Evaluasi Teknis: {audit.decision_rationale}
              </p>
            )}
            <div className="mt-2 flex flex-wrap gap-3 font-mono text-[10px] opacity-80">
              <span>SHA-256: {audit.file_sha256.slice(0, 24)}...</span>
              <span>pHash: {audit.perceptual_hash}</span>
            </div>
          </div>

          {/* Side-by-side Dual Linked Evidence Paths */}
          <div className="grid gap-4 md:grid-cols-2">
            {/* Path 1 */}
            <div className="rounded-xl border border-slate-200 bg-slate-50/70 p-4">
              <div className="mb-3 flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <Lock className="h-4 w-4 text-sky-700" />
                  <h3 className="text-xs font-bold uppercase tracking-wider text-sky-900">
                    Jalur 1 · C2PA &amp; Soft-Binding
                  </h3>
                </div>
                <span className="font-mono text-[10px] font-semibold text-slate-500">
                  {p1.path1_latency_ms.toFixed(1)} ms
                </span>
              </div>

              <div>
                <BoolRow
                  label="Manifes JUMBF C2PA"
                  value={p1.jumbf_present}
                  trueText="Utuh (Present)"
                  falseText="Tidak Ada / Terlucuti"
                />
                <BoolRow
                  label="Tanda Tangan COSE & Hash"
                  value={p1.jumbf_present ? p1.jumbf_signature_valid : false}
                  trueText="Terverifikasi"
                  falseText="Tidak Terverifikasi"
                />
                <BoolRow
                  label="Rantai X.509 Root CA"
                  value={p1.cert_chain_valid}
                  trueText={`Valid (${p1.signer_role ?? "TRUSTED"})`}
                  falseText="Tidak Tepercaya / Absen"
                />
                <BoolRow
                  label="Stempel Waktu TSA"
                  value={p1.tsa_valid}
                  trueText={p1.tsa_timestamp ?? "Valid"}
                  falseText="Absen / Tidak Valid"
                />
                <BoolRow
                  label="trainedAlgorithmicMedia (AI)"
                  value={p1.trained_algorithmic_media}
                  trueText="TRUE (Konten AI)"
                  falseText="FALSE (Organik)"
                  invertDanger
                />
                <BoolRow
                  label="Otorisasi cawg.identity (ZKP)"
                  value={p1.cawg_identity_valid}
                  trueText="Valid (Schnorr ZKP)"
                  falseText={
                    p1.cawg_identity_present ? "Tidak Valid / Dicabut" : "Tidak Ada Izin ZKP"
                  }
                />
                <BoolRow
                  label="TrustMark Soft-Binding"
                  value={p1.soft_binding_detected}
                  trueText={
                    p1.soft_binding_recovered ? "Pulih via /matches/byContent" : "Terdeteksi"
                  }
                  falseText="Tidak Terdeteksi"
                />
                <BoolRow
                  label="Deduplikasi Hash Terblokir"
                  value={p1.blocked_hash_match}
                  trueText={`COCOK (${p1.blocked_hash_match_type ?? "HASH"})`}
                  falseText="Bersih"
                  invertDanger
                />
              </div>

              {p1.recovered_manifest_id && (
                <div className="mt-3 rounded-lg border border-amber-300 bg-amber-50 p-2.5 text-[11px] text-amber-950">
                  <div className="flex items-center gap-1.5 font-bold">
                    <Sparkles className="h-3.5 w-3.5 text-amber-700" />
                    Manifes Dipulihkan via Soft-Binding API
                  </div>
                  <p className="mt-1 break-all font-mono text-[10px]">
                    ID: {p1.recovered_manifest_id}
                  </p>
                </div>
              )}

              {p1.cawg_subject_did && (
                <div className="mt-2 flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-2.5 py-2 font-mono text-[10px] text-slate-700">
                  <Fingerprint className="h-3.5 w-3.5 shrink-0 text-emerald-700" />
                  <span className="truncate">Subject DID: {p1.cawg_subject_did}</span>
                </div>
              )}
            </div>

            {/* Path 2 */}
            <div className="rounded-xl border border-slate-200 bg-slate-50/70 p-4">
              <div className="mb-3 flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <Waves className="h-4 w-4 text-indigo-700" />
                  <h3 className="text-xs font-bold uppercase tracking-wider text-indigo-900">
                    Jalur 2 · Forensik Sinyal Independen
                  </h3>
                </div>
                <span className="font-mono text-[10px] font-semibold text-slate-500">
                  {p2.path2_latency_ms.toFixed(1)} ms
                </span>
              </div>

              <div className="mb-4 rounded-lg border border-slate-200 bg-white p-3">
                <div className="flex items-baseline justify-between">
                  <span className="text-xs font-medium text-slate-600">
                    Skor Anomali Forensik
                  </span>
                  <span
                    className={`font-mono text-2xl font-extrabold ${
                      p2.forensic_fake_score >= 0.75
                        ? "text-red-700"
                        : p2.forensic_fake_score >= 0.5
                          ? "text-amber-700"
                          : "text-emerald-700"
                    }`}
                  >
                    {(p2.forensic_fake_score * 100).toFixed(1)}%
                  </span>
                </div>
                <p className="mt-1 text-[10px] text-slate-500">
                  Ambang Hijau &lt; 50% · Ambang Merah ≥ 75% (Independen dari Jalur 1)
                </p>
              </div>

              <div className="space-y-2.5">
                <MeterBar label="Spektrum FFT Frekuensi Tinggi" value={p2.fft_high_freq_anomaly} />
                <MeterBar label="Artefak Blok DCT 8x8" value={p2.dct_block_anomaly} />
                <MeterBar label="Inkonsistensi Noise Residu" value={p2.noise_residual_anomaly} />
                <MeterBar label="Residu Neural PyTorch SRM" value={p2.neural_artifact_score} />
                <MeterBar label="Error Level Analysis (ELA)" value={p2.ela_compression_anomaly} />
              </div>

              {p2.regeneration_attack_suspected && (
                <div className="mt-3 flex items-center gap-2 rounded-lg border border-red-200 bg-red-50 p-2.5 text-[11px] font-medium text-red-900">
                  <ShieldAlert className="h-4 w-4 shrink-0 text-red-700" />
                  <span>Terindikasi artefak Regeneration Attack / penghapusan watermark.</span>
                </div>
              )}
            </div>
          </div>

          {/* Evidence Notes */}
          <div className="grid gap-4 md:grid-cols-2">
            <div className="rounded-xl border border-slate-200 bg-white p-3.5">
              <div className="mb-1.5 flex items-center gap-1.5 text-[11px] font-bold text-slate-800">
                <Activity className="h-3.5 w-3.5 text-sky-700" />
                Catatan Verifikasi Jalur 1
              </div>
              <ul className="space-y-1 text-[11px] text-slate-600">
                {p1.verification_notes.map((n, idx) => (
                  <li key={idx}>• {n}</li>
                ))}
              </ul>
            </div>
            <div className="rounded-xl border border-slate-200 bg-white p-3.5">
              <div className="mb-1.5 flex items-center gap-1.5 text-[11px] font-bold text-slate-800">
                <Clock className="h-3.5 w-3.5 text-indigo-700" />
                Catatan Analisis Sinyal Jalur 2
              </div>
              <ul className="space-y-1 text-[11px] text-slate-600">
                {p2.analysis_notes.map((n, idx) => (
                  <li key={idx}>• {n}</li>
                ))}
              </ul>
            </div>
          </div>

          {audit.auto_takedown_case_id && (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-red-200 bg-red-50 p-4">
              <div className="text-xs text-red-950">
                <p className="font-bold">
                  Kasus SAMAN 2.0 &amp; Berita Acara MK 311 Otomatis Diterbitkan
                </p>
                <p className="font-mono text-[11px] text-red-800">
                  Case ID: {audit.auto_takedown_case_id} · SLA Darurat 4 Jam
                </p>
              </div>
              <Link
                href={`/saman?case=${encodeURIComponent(audit.auto_takedown_case_id)}`}
                onClick={onClose}
                className="rounded-lg bg-red-600 px-3.5 py-2 text-xs font-bold text-white shadow-sm transition hover:bg-red-700"
              >
                Buka Dashboard SAMAN 2.0 →
              </Link>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

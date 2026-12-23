"use client";

import Link from "next/link";
import { useCallback, useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  Camera,
  CheckCircle2,
  Clock,
  Cpu,
  FlaskConical,
  ImageOff,
  Play,
  RefreshCw,
  Scissors,
  ShieldAlert,
  Sparkles,
  Upload,
} from "lucide-react";
import { CredentialsModal } from "@/components/CredentialsModal";
import { StatusBadge } from "@/components/StatusBadge";
import {
  fetchSampleAsFile,
  getSampleImageUrl,
  listPseAudits,
  listSamples,
  signAiViaProvider,
  signOrganicViaProvider,
  uploadPseMedia,
} from "@/lib/api";
import type { MediaAuditResponse, SampleInfo } from "@/lib/types";

const SAMPLE_FILENAMES = new Set([
  "01_organic_signed.jpg",
  "02_legacy_unverified.jpg",
  "03_deepfake_unauth.jpg",
  "04_deepfake_stripped.jpg",
]);

const SESSION_THUMB_STORAGE_KEY = "sovereign_feed_client_thumbs_v1";

function loadSessionThumbCache(): Record<string, string> {
  if (typeof window === "undefined") return {};
  try {
    const raw = window.sessionStorage.getItem(SESSION_THUMB_STORAGE_KEY);
    return raw ? (JSON.parse(raw) as Record<string, string>) : {};
  } catch {
    return {};
  }
}

function saveSessionThumb(sha256: string, auditId: string, dataUrl: string): void {
  if (typeof window === "undefined" || !dataUrl) return;
  try {
    const current = loadSessionThumbCache();
    const next: Record<string, string> = {
      [sha256]: dataUrl,
      [auditId]: dataUrl,
      ...current,
    };
    next[sha256] = dataUrl;
    next[auditId] = dataUrl;
    // Cap to 36 entries so sessionStorage stays tiny (100% browser-only, never sent to server)
    const entries = Object.entries(next).slice(0, 36);
    window.sessionStorage.setItem(SESSION_THUMB_STORAGE_KEY, JSON.stringify(Object.fromEntries(entries)));
  } catch {
    // ignore storage quota
  }
}

async function createClientMicroThumbnail(sourceFile: File): Promise<string> {
  const objectUrl = URL.createObjectURL(sourceFile);
  try {
    const img = await new Promise<HTMLImageElement>((resolve, reject) => {
      const el = new Image();
      el.onload = () => resolve(el);
      el.onerror = () => reject(new Error("thumb load error"));
      el.src = objectUrl;
    });
    const maxDim = 280;
    const scale = Math.min(1, maxDim / Math.max(img.naturalWidth || 1, img.naturalHeight || 1));
    const canvas = document.createElement("canvas");
    canvas.width = Math.max(1, Math.round(img.naturalWidth * scale));
    canvas.height = Math.max(1, Math.round(img.naturalHeight * scale));
    const ctx = canvas.getContext("2d");
    if (!ctx) return "";
    ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
    return canvas.toDataURL("image/jpeg", 0.72);
  } catch {
    return "";
  } finally {
    URL.revokeObjectURL(objectUrl);
  }
}

async function stripMetadataInBrowserQ75(sourceFile: File): Promise<File> {
  const objectUrl = URL.createObjectURL(sourceFile);
  try {
    const img = await new Promise<HTMLImageElement>((resolve, reject) => {
      const el = new Image();
      el.onload = () => resolve(el);
      el.onerror = () => reject(new Error("Gagal memuat gambar untuk pelucutan metadata."));
      el.src = objectUrl;
    });
    const canvas = document.createElement("canvas");
    canvas.width = img.naturalWidth;
    canvas.height = img.naturalHeight;
    const ctx = canvas.getContext("2d");
    if (!ctx) throw new Error("Canvas 2D tidak tersedia.");
    ctx.drawImage(img, 0, 0);
    const blob = await new Promise<Blob>((resolve, reject) => {
      canvas.toBlob(
        (b) => (b ? resolve(b) : reject(new Error("Gagal mengompresi ulang JPEG Q=75."))),
        "image/jpeg",
        0.75
      );
    });
    const baseName = sourceFile.name.replace(/\.[^.]+$/, "");
    return new File([blob], `stripped_q75_${baseName}.jpg`, { type: "image/jpeg" });
  } finally {
    URL.revokeObjectURL(objectUrl);
  }
}

function bufferContainsAscii(bytes: Uint8Array, needle: string): boolean {
  const nLen = needle.length;
  if (nLen === 0 || bytes.length < nLen) return false;
  const codes = Array.from(needle).map((ch) => ch.charCodeAt(0));
  const first = codes[0]!;
  const limit = bytes.length - nLen;
  for (let i = 0; i <= limit; i++) {
    if (bytes[i] !== first) continue;
    let ok = true;
    for (let j = 1; j < nLen; j++) {
      if (bytes[i + j] !== codes[j]) {
        ok = false;
        break;
      }
    }
    if (ok) return true;
  }
  return false;
}

async function normalizeLargeUploadForVercel(file: File): Promise<File> {
  // Vercel Functions cap request payloads at 4.5 MB. Keep files <= 3.8 MB byte-identical.
  if (file.size <= 3.8 * 1024 * 1024) return file;

  const bytes = new Uint8Array(await file.arrayBuffer());
  const hasEmbeddedProvenance =
    bufferContainsAscii(bytes, "c2pa") ||
    bufferContainsAscii(bytes, "jumb") ||
    bufferContainsAscii(bytes, "caBX") ||
    bufferContainsAscii(bytes, "DigitalSourceType") ||
    bufferContainsAscii(bytes, "parameters") ||
    bufferContainsAscii(bytes, "KSampler");

  if (hasEmbeddedProvenance) {
    if (file.size > 4.4 * 1024 * 1024) {
      throw new Error(
        "Berkas melebihi batas payload 4.5 MB Vercel dan memiliki metadata C2PA/AI tertanam (tidak dikecilkan otomatis agar tanda tangan kriptografis tetap utuh)."
      );
    }
    return file;
  }

  // Plain high-megapixel camera photo (>3.8 MB, no C2PA): downscale gently to <=1920px Q=0.92
  const objectUrl = URL.createObjectURL(file);
  try {
    const img = await new Promise<HTMLImageElement>((resolve, reject) => {
      const el = new Image();
      el.onload = () => resolve(el);
      el.onerror = () => reject(new Error("Gagal membaca berkas gambar ukuran besar."));
      el.src = objectUrl;
    });
    const maxDim = 1920;
    const scale = Math.min(1, maxDim / Math.max(img.naturalWidth || 1, img.naturalHeight || 1));
    const canvas = document.createElement("canvas");
    canvas.width = Math.max(1, Math.round(img.naturalWidth * scale));
    canvas.height = Math.max(1, Math.round(img.naturalHeight * scale));
    const ctx = canvas.getContext("2d");
    if (!ctx) return file;
    ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
    const blob = await new Promise<Blob>((resolve, reject) => {
      canvas.toBlob(
        (b) => (b ? resolve(b) : reject(new Error("Gagal menyesuaikan ukuran gambar."))),
        "image/jpeg",
        0.92
      );
    });
    return new File([blob], file.name, { type: "image/jpeg" });
  } finally {
    URL.revokeObjectURL(objectUrl);
  }
}

export default function FeedPage() {
  const [samples, setSamples] = useState<SampleInfo[]>([]);
  const [audits, setAudits] = useState<MediaAuditResponse[]>([]);
  const [previewMap, setPreviewMap] = useState<Record<string, string>>({});
  const [selectedAudit, setSelectedAudit] = useState<MediaAuditResponse | null>(null);

  // Manual upload & live simulator state
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [uploadFile, setUploadFile] = useState<File | null>(null);
  const [lastSignedFile, setLastSignedFile] = useState<File | null>(null);
  const [uploaderHandle, setUploaderHandle] = useState("@warga_demo");
  const [consentTokenId, setConsentTokenId] = useState("");
  const [busyLabel, setBusyLabel] = useState<string | null>(null);
  const [infoMsg, setInfoMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const loadInitial = useCallback(async () => {
    try {
      const [sList, aList] = await Promise.all([listSamples(), listPseAudits()]);
      setSamples(sList);
      setAudits(aList);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Gagal memuat feed PSE.");
    }
  }, []);

  useEffect(() => {
    setPreviewMap(loadSessionThumbCache());
    void loadInitial();
  }, [loadInitial]);

  async function submitFile(rawFile: File, handle: string) {
    const file = await normalizeLargeUploadForVercel(rawFile);
    const [objectUrl, microDataUrl, result] = await Promise.all([
      Promise.resolve(URL.createObjectURL(file)),
      createClientMicroThumbnail(file),
      uploadPseMedia(file, handle),
    ]);
    if (microDataUrl) {
      saveSessionThumb(result.file_sha256, result.audit_id, microDataUrl);
    }
    setPreviewMap((prev) => ({
      ...prev,
      [result.audit_id]: microDataUrl || objectUrl,
      [result.file_sha256]: microDataUrl || objectUrl,
    }));
    setAudits((prev) => [result, ...prev.filter((x) => x.audit_id !== result.audit_id)]);
    return result;
  }

  async function handleManualUpload(e: React.FormEvent) {
    e.preventDefault();
    if (!uploadFile) {
      setErrorMsg("Pilih berkas gambar JPEG/PNG untuk diunggah.");
      return;
    }
    setBusyLabel(`Mengaudit ${uploadFile.name} (Jalur 1 || Jalur 2)...`);
    setErrorMsg(null);
    setInfoMsg(null);
    try {
      const res = await submitFile(uploadFile, uploaderHandle);
      setSelectedAudit(res);
      setUploadFile(null);
      if (fileInputRef.current) {
        fileInputRef.current.value = "";
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Gagal mengunggah media.");
    } finally {
      setBusyLabel(null);
    }
  }

  async function handleRunSample(sample: SampleInfo) {
    setBusyLabel(`Menjalankan audit bukti ganda untuk ${sample.filename}...`);
    setErrorMsg(null);
    setInfoMsg(null);
    try {
      const file = await fetchSampleAsFile(sample.filename);
      const handle =
        sample.expected_color === "GREEN"
          ? "@kamera_tepercaya"
          : sample.expected_color === "YELLOW"
            ? "@kamera_lama_id"
            : "@akun_pengunggah_ai";
      const res = await submitFile(file, handle);
      setSelectedAudit(res);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : `Gagal menguji ${sample.filename}`);
    } finally {
      setBusyLabel(null);
    }
  }

  async function handleRunAllFour() {
    setErrorMsg(null);
    setInfoMsg(null);
    for (const s of samples) {
      if (!s.exists) continue;
      setBusyLabel(`Menguji ${s.filename} (${s.title})...`);
      try {
        const file = await fetchSampleAsFile(s.filename);
        const handle =
          s.expected_color === "GREEN"
            ? "@kamera_tepercaya"
            : s.expected_color === "YELLOW"
              ? "@kamera_lama_id"
              : "@akun_pengunggah_ai";
        await submitFile(file, handle);
      } catch (err) {
        setErrorMsg(err instanceof Error ? err.message : `Gagal pada ${s.filename}`);
        break;
      }
    }
    setBusyLabel(null);
  }

  async function handleSimulateOrganic() {
    setBusyLabel("Simulasi Kamera Tepercaya: menandatangani C2PA Organik + Audit PSE...");
    setErrorMsg(null);
    setInfoMsg(null);
    try {
      const rawSrc = uploadFile ?? (await fetchSampleAsFile("02_legacy_unverified.jpg"));
      const src = await normalizeLargeUploadForVercel(rawSrc);
      const tokenClean = consentTokenId.trim() || undefined;
      const signed = await signOrganicViaProvider(src, tokenClean);
      setLastSignedFile(signed.file);
      if (tokenClean) setConsentTokenId("");
      const res = await submitFile(signed.file, "@simulasi_kamera_organik");
      setSelectedAudit(res);
      setInfoMsg(
        `Generate Organic selesai (Manifest ${signed.manifestId.slice(0, 26)}...${
          tokenClean ? ", cawg.identity ZKP terpasang" : ""
        }) → status ${res.status_color}.`
      );
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Simulasi Generate Organic gagal.");
    } finally {
      setBusyLabel(null);
    }
  }

  async function handleSimulateAiDeepfake() {
    const tokenClean = consentTokenId.trim() || undefined;
    setBusyLabel(
      tokenClean
        ? "Simulasi Penyedia AI: memvalidasi ZKP Consent Gate + menyematkan C2PA & TrustMark..."
        : "Simulasi Penyedia AI: menyematkan C2PA + TrustMark tanpa ZKP + Audit PSE..."
    );
    setErrorMsg(null);
    setInfoMsg(null);
    try {
      const rawSrc = uploadFile ?? (await fetchSampleAsFile("02_legacy_unverified.jpg"));
      const src = await normalizeLargeUploadForVercel(rawSrc);
      const signed = await signAiViaProvider(src, tokenClean, true);
      setLastSignedFile(signed.file);
      if (tokenClean) setConsentTokenId("");
      const res = await submitFile(
        signed.file,
        signed.cawgValid ? "@simulasi_ai_berizin_zkp" : "@simulasi_ai_tanpa_izin"
      );
      setSelectedAudit(res);
      setInfoMsg(
        `Generate AI ${signed.cawgValid ? "Berizin ZKP (cawg.identity VALID)" : "Tanpa Izin"} selesai (${signed.watermarkAlg} terdaftar di registri) → status ${res.status_color}. Klik "Strip Metadata (Q=75)" untuk menguji pemulihan Soft-Binding!`
      );
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Simulasi Generate AI Deepfake gagal.");
    } finally {
      setBusyLabel(null);
    }
  }

  async function handleSimulateStripMetadata() {
    setBusyLabel("Melucuti seluruh EXIF/JUMBF & mengompresi ulang JPEG Q=75 + Audit PSE...");
    setErrorMsg(null);
    setInfoMsg(null);
    try {
      const src =
        lastSignedFile ?? uploadFile ?? (await fetchSampleAsFile("03_deepfake_unauth.jpg"));
      const stripped = await stripMetadataInBrowserQ75(src);
      const res = await submitFile(stripped, "@simulasi_pelucut_metadata");
      setSelectedAudit(res);
      setInfoMsg(
        `Strip Metadata (Q=75) pada ${src.name} selesai → JUMBF=${
          res.path1_c2pa_json.jumbf_present ? "Ada" : "Terlucuti"
        }, TrustMark Pulih=${res.path1_c2pa_json.soft_binding_recovered ? "YA" : "Tidak"} → status ${
          res.status_color
        }.`
      );
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Simulasi Strip Metadata gagal.");
    } finally {
      setBusyLabel(null);
    }
  }

  function resolveThumbnail(audit: MediaAuditResponse): string | null {
    if (previewMap[audit.audit_id]) return previewMap[audit.audit_id]!;
    if (previewMap[audit.file_sha256]) return previewMap[audit.file_sha256]!;
    if (SAMPLE_FILENAMES.has(audit.filename)) return getSampleImageUrl(audit.filename);
    for (const sName of SAMPLE_FILENAMES) {
      const stem = sName.replace(/\.jpg$/, "");
      if (audit.filename.includes(stem)) return getSampleImageUrl(sName);
    }
    return null;
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <span className="font-mono text-[11px] font-bold uppercase tracking-widest text-sky-700">
            Layar 2 · Pilar 2 · Gerbang Distribusi PSE
          </span>
          <h1 className="text-2xl font-extrabold text-slate-900">
            Feed Media Sosial PSE &amp; Lencana 3 Warna
          </h1>
          <p className="text-xs text-slate-600">
            Setiap unggahan diaudit paralel oleh Jalur 1 (C2PA JUMBF + Soft-Binding TrustMark +
            Metadata AI) dan Jalur 2 (Neural SwinV2 ONNX + Forensik Sinyal). Klik lencana warna
            untuk membuka Content Credentials.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadInitial()}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-700 shadow-sm transition hover:bg-slate-50"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          Segarkan Feed
        </button>
      </div>

      {errorMsg && (
        <div className="rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-xs font-medium text-red-900">
          {errorMsg}
        </div>
      )}

      {infoMsg && (
        <div className="rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-xs font-medium text-emerald-900">
          {infoMsg}
        </div>
      )}

      {busyLabel && (
        <div className="flex items-center gap-2.5 rounded-xl border border-sky-200 bg-sky-50 px-4 py-3 text-xs font-semibold text-sky-900">
          <Sparkles className="h-4 w-4 animate-spin text-sky-700" />
          <span>{busyLabel}</span>
        </div>
      )}

      {/* Top Controls: 4 Preset Samples + Upload & Live Provider Simulator */}
      <div className="grid gap-5 lg:grid-cols-12">
        {/* 4 Preset Test Scenarios */}
        <div className="space-y-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm lg:col-span-7">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <FlaskConical className="h-4 w-4 text-emerald-700" />
              <h2 className="text-sm font-bold text-slate-900">
                Prasetel Uji Cepat 4 Sampel (samples/)
              </h2>
            </div>
            <button
              type="button"
              disabled={busyLabel !== null || samples.length === 0}
              onClick={() => void handleRunAllFour()}
              className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-bold text-white shadow-sm transition hover:bg-emerald-700 disabled:opacity-40"
            >
              <Play className="h-3.5 w-3.5" />
              Uji Semua 4 Sampel
            </button>
          </div>

          <div className="grid gap-2.5 sm:grid-cols-2">
            {samples.map((s) => (
              <button
                key={s.filename}
                type="button"
                disabled={!s.exists || busyLabel !== null}
                onClick={() => void handleRunSample(s)}
                className="group flex flex-col justify-between rounded-xl border border-slate-200 bg-slate-50/70 p-3.5 text-left transition hover:border-sky-400 hover:bg-white hover:shadow-sm disabled:opacity-40"
              >
                <div className="space-y-1.5">
                  <div className="flex flex-wrap items-center justify-between gap-1.5">
                    <span className="font-mono text-[11px] font-bold text-sky-800">
                      {s.filename}
                    </span>
                    <StatusBadge color={s.expected_color} compact />
                  </div>
                  <p className="text-xs font-bold text-slate-900">{s.title}</p>
                  <p className="text-[11px] leading-relaxed text-slate-600">{s.description}</p>
                </div>
                <span className="mt-2.5 font-mono text-[10px] font-bold text-emerald-700 group-hover:underline">
                  Unggah &amp; Audit Nyata →
                </span>
              </button>
            ))}
          </div>
        </div>

        {/* Manual Upload + Live Provider & Strip Metadata Simulator */}
        <div className="flex flex-col justify-between gap-4 rounded-2xl border border-slate-200 bg-white p-5 shadow-sm lg:col-span-5">
          <form onSubmit={(e) => void handleManualUpload(e)} className="space-y-3">
            <h2 className="flex items-center gap-2 text-sm font-bold text-slate-900">
              <Upload className="h-4 w-4 text-sky-700" />
              Unggah Media &amp; Simulasi Hulu C2PA
            </h2>
            <div>
              <label className="mb-1 block text-xs font-semibold text-slate-700">
                Handle Pengunggah
              </label>
              <input
                type="text"
                value={uploaderHandle}
                onChange={(e) => setUploaderHandle(e.target.value)}
                className="w-full rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 focus:border-sky-600 focus:outline-none"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-semibold text-slate-700">
                Berkas Citra (JPEG/PNG/WebP)
              </label>
              <input
                ref={fileInputRef}
                type="file"
                accept="image/jpeg,image/png,image/webp"
                onChange={(e) => setUploadFile(e.target.files?.[0] ?? null)}
                className="block w-full rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs text-slate-700 file:mr-2.5 file:rounded-lg file:border-0 file:bg-slate-900 file:px-2.5 file:py-1 file:text-xs file:font-semibold file:text-white"
              />
            </div>
            <button
              type="submit"
              disabled={!uploadFile || busyLabel !== null}
              className="w-full rounded-xl bg-slate-900 px-4 py-2.5 text-xs font-bold text-white shadow-sm transition hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-40"
            >
              Unggah Langsung ke /api/pse/upload
            </button>
          </form>

          {/* Direct Simulation Buttons: Generate Organic / Generate AI Deepfake / Strip Metadata */}
          <div className="space-y-2.5 border-t border-slate-200 pt-3.5">
            <div className="flex items-center justify-between gap-2">
              <p className="text-[11px] font-bold uppercase tracking-wider text-slate-500">
                Simulasi Cepat Pipeline Hulu &amp; Serangan Metadata
              </p>
              <Link
                href="/vault"
                className="font-mono text-[10px] font-semibold text-emerald-700 hover:underline"
              >
                Ambil Token ZKP →
              </Link>
            </div>
            <div>
              <input
                type="text"
                value={consentTokenId}
                onChange={(e) => setConsentTokenId(e.target.value)}
                placeholder="Opsional: tempel One-Time ZKP Token ID dari /vault untuk Consent Gate"
                className="w-full rounded-lg border border-slate-300 bg-slate-50 px-2.5 py-1.5 font-mono text-[11px] text-slate-900 placeholder:text-slate-400 focus:border-emerald-600 focus:bg-white focus:outline-none"
              />
            </div>
            <div className="grid grid-cols-3 gap-2">
              <button
                type="button"
                disabled={busyLabel !== null}
                onClick={() => void handleSimulateOrganic()}
                className="inline-flex flex-col items-center justify-center gap-1 rounded-xl border border-emerald-200 bg-emerald-50 px-2 py-2.5 text-center text-[11px] font-bold text-emerald-900 transition hover:bg-emerald-100 disabled:opacity-40"
              >
                <Camera className="h-4 w-4 text-emerald-700" />
                <span>Generate Organic</span>
              </button>
              <button
                type="button"
                disabled={busyLabel !== null}
                onClick={() => void handleSimulateAiDeepfake()}
                className="inline-flex flex-col items-center justify-center gap-1 rounded-xl border border-red-200 bg-red-50 px-2 py-2.5 text-center text-[11px] font-bold text-red-900 transition hover:bg-red-100 disabled:opacity-40"
              >
                <Cpu className="h-4 w-4 text-red-700" />
                <span>Generate AI Deepfake</span>
              </button>
              <button
                type="button"
                disabled={busyLabel !== null}
                onClick={() => void handleSimulateStripMetadata()}
                className="inline-flex flex-col items-center justify-center gap-1 rounded-xl border border-amber-300 bg-amber-50 px-2 py-2.5 text-center text-[11px] font-bold text-amber-950 transition hover:bg-amber-100 disabled:opacity-40"
              >
                <Scissors className="h-4 w-4 text-amber-700" />
                <span>Strip Metadata (Q=75)</span>
              </button>
            </div>
          </div>
        </div>
      </div>

      {/* Feed Cards Grid */}
      <section className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-bold uppercase tracking-wider text-slate-800">
            Linimasa Unggahan PSE Terverifikasi ({audits.length})
          </h2>
          <span className="font-mono text-[11px] text-slate-500">
            Klik lencana warna di sudut kanan atas untuk membuka modal Content Credentials
          </span>
        </div>

        {audits.length === 0 ? (
          <div className="rounded-2xl border border-dashed border-slate-300 bg-white p-10 text-center text-xs text-slate-500">
            Belum ada unggahan media. Klik salah satu prasetel sampel di atas atau tombol{" "}
            <strong className="text-emerald-700">Uji Semua 4 Sampel</strong>.
          </div>
        ) : (
          <div className="grid gap-5 sm:grid-cols-2 lg:grid-cols-3">
            {audits.map((audit) => {
              const thumb = resolveThumbnail(audit);
              const p1 = audit.path1_c2pa_json;
              const p2 = audit.path2_forensics_json;
              return (
                <article
                  key={audit.audit_id}
                  className={`flex flex-col overflow-hidden rounded-2xl border bg-white shadow-sm transition hover:shadow-md ${
                    audit.status_color === "RED"
                      ? "border-red-300"
                      : audit.status_color === "GREEN"
                        ? "border-emerald-200"
                        : "border-amber-300"
                  }`}
                >
                  {/* Media Thumbnail + Clickable Top-Right 3-Color Badge */}
                  <div className="relative h-56 w-full overflow-hidden bg-slate-100">
                    {thumb ? (
                      <img
                        src={thumb}
                        alt={audit.filename}
                        className={`h-full w-full object-cover transition ${
                          audit.quarantined ? "scale-105 blur-md brightness-50" : ""
                        }`}
                      />
                    ) : (
                      <div className="flex h-full w-full flex-col items-center justify-center gap-2 bg-slate-100 px-6 text-center text-slate-500">
                        <ImageOff className="h-8 w-8 opacity-45" />
                        <span className="max-w-full truncate font-mono text-[11px] font-semibold text-slate-700">
                          {audit.filename}
                        </span>
                        <span className="text-[10px] leading-snug text-slate-400">
                          Pratinjau tidak disimpan di server (Privasi Zero-Raw-Media ISO/IEC 24745)
                        </span>
                      </div>
                    )}

                    {/* Top-right Clickable 3-Color Badge */}
                    <div className="absolute right-3 top-3 z-20">
                      <StatusBadge
                        color={audit.status_color}
                        quarantined={audit.quarantined}
                        compact
                        onClick={() => setSelectedAudit(audit)}
                        title="Klik untuk membuka modal Content Credentials"
                      />
                    </div>

                    {/* Top-left Content Credentials trigger */}
                    <button
                      type="button"
                      onClick={() => setSelectedAudit(audit)}
                      title="Buka Content Credentials & Detail Bukti Ganda"
                      className="absolute left-3 top-3 z-20 inline-flex h-8 w-8 items-center justify-center rounded-full border border-slate-900/20 bg-white/95 font-mono text-xs font-extrabold text-slate-900 shadow-sm transition hover:scale-105"
                    >
                      cr
                    </button>

                    {/* Restored via Counter-Notice Pill */}
                    {audit.status_color === "RED" && !audit.quarantined && (
                      <div className="absolute bottom-3 left-3 z-20 inline-flex items-center gap-1 rounded-full border border-emerald-300 bg-emerald-50/95 px-2.5 py-1 font-mono text-[10px] font-bold text-emerald-900 shadow-sm">
                        <CheckCircle2 className="h-3 w-3 text-emerald-700" />
                        DIPULIHKAN (COUNTER-NOTICE)
                      </div>
                    )}

                    {/* Quarantine Overlay for RED */}
                    {audit.quarantined && (
                      <div className="absolute inset-0 z-10 flex flex-col items-center justify-center bg-red-950/55 p-4 text-center backdrop-blur-[2px]">
                        <ShieldAlert className="h-8 w-8 text-red-200" />
                        <p className="mt-1.5 text-xs font-extrabold text-white">
                          DIKARANTINA OTOMATIS (REJECT-ON-UPLOAD)
                        </p>
                        <p className="mt-0.5 text-[11px] text-red-100">
                          Berita Acara MK 311 terbit · SLA Darurat 4 Jam
                        </p>
                      </div>
                    )}
                  </div>

                  {/* Card Body */}
                  <div className="flex flex-1 flex-col justify-between space-y-3 p-4">
                    <div className="space-y-1.5">
                      <div className="flex items-center justify-between gap-2">
                        <span className="truncate text-xs font-bold text-slate-900">
                          {audit.uploader_handle}
                        </span>
                        <span className="inline-flex items-center gap-1 font-mono text-[10px] font-semibold text-slate-500">
                          <Clock className="h-3 w-3" />
                          {audit.audit_latency_ms.toFixed(0)} ms
                        </span>
                      </div>
                      <p className="truncate font-mono text-[11px] text-slate-500">
                        {audit.filename}
                      </p>

                      {/* Mini telemetry chips showing clear detection source */}
                      <div className="flex flex-wrap gap-1.5 pt-1 font-mono text-[10px]">
                        <span className="rounded-md border border-slate-200 bg-slate-100 px-2 py-0.5 font-semibold text-slate-700">
                          C2PA: {p1.jumbf_present ? "Ada" : "Kosong"}
                        </span>
                        {p1.trained_algorithmic_media === true && p1.jumbf_present && (
                          <span className="rounded-md border border-red-300 bg-red-100 px-2 py-0.5 font-bold text-red-900">
                            Klaim AI{p1.cert_issuer ? ` (${p1.cert_issuer.split(",")[0]})` : ""}
                          </span>
                        )}
                        {p1.signer_role === "EMBEDDED_AI_METADATA" && (
                          <span className="rounded-md border border-red-300 bg-red-100 px-2 py-0.5 font-bold text-red-900">
                            Metadata AI
                          </span>
                        )}
                        {p1.soft_binding_recovered && (
                          <span className="rounded-md border border-amber-300 bg-amber-100 px-2 py-0.5 font-bold text-amber-900">
                            TrustMark Pulih
                          </span>
                        )}
                        {p1.blocked_hash_match && (
                          <span className="rounded-md border border-red-300 bg-red-100 px-2 py-0.5 font-bold text-red-900">
                            Hash Diblokir
                          </span>
                        )}
                        {audit.status_color === "YELLOW" && !p1.jumbf_present && !p1.soft_binding_recovered && (
                          <span className="inline-flex items-center gap-0.5 rounded-md border border-amber-300 bg-amber-50 px-2 py-0.5 font-semibold text-amber-900">
                            <AlertTriangle className="h-2.5 w-2.5" />
                            Zero-Trust
                          </span>
                        )}
                        <span
                          className={`rounded-md border px-2 py-0.5 font-semibold ${
                            p2.forensic_fake_score >= 0.75
                              ? "border-red-300 bg-red-100 font-bold text-red-900"
                              : "border-slate-200 bg-slate-100 text-slate-700"
                          }`}
                        >
                          Sinyal: {(p2.forensic_fake_score * 100).toFixed(1)}%
                        </span>
                      </div>
                    </div>

                    <div className="flex items-center justify-between gap-2 border-t border-slate-100 pt-3">
                      <button
                        type="button"
                        onClick={() => setSelectedAudit(audit)}
                        className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-[11px] font-bold text-slate-800 transition hover:border-slate-900 hover:bg-slate-900 hover:text-white"
                      >
                        Content Credentials (cr)
                      </button>

                      {audit.auto_takedown_case_id && (
                        <Link
                          href={`/saman?case=${encodeURIComponent(audit.auto_takedown_case_id)}`}
                          className="text-[11px] font-bold text-red-700 hover:underline"
                        >
                          Kasus SAMAN →
                        </Link>
                      )}
                    </div>
                  </div>
                </article>
              );
            })}
          </div>
        )}
      </section>

      <CredentialsModal audit={selectedAudit} onClose={() => setSelectedAudit(null)} />
    </div>
  );
}

import Link from "next/link";
import {
  ArrowRight,
  Fingerprint,
  Gavel,
  Layers,
  Lock,
  Newspaper,
  ShieldCheck,
} from "lucide-react";
import { StatusBadge } from "@/components/StatusBadge";

const PILLARS = [
  {
    href: "/vault",
    step: "LAYAR 1 · PILAR 1",
    title: "Sovereign Biometric Vault",
    subtitle: "Enrolmen Lokal ISO/IEC 24745:2022 · BCH Fuzzy Extractor · Schnorr ZKP",
    description:
      "Ekstraksi embedding wajah 512-d dilakukan murni di RAM lalu langsung dihapus. Server hanya menyimpan DID, kunci publik P-256, helper string BCH non-invertible, komitmen SHA-256, dan W3C VC 2.0.",
    icon: Fingerprint,
    accent: "border-emerald-200 hover:border-emerald-400",
    iconBg: "bg-emerald-50 text-emerald-700 border-emerald-200",
    cta: "Buka Vault Warga",
  },
  {
    href: "/feed",
    step: "LAYAR 2 · PILAR 2",
    title: "Gerbang Distribusi PSE & C2PA",
    subtitle: "Hard Binding JUMBF + Soft Binding TrustMark + Modal Content Credentials",
    description:
      "Uji unggahan media nyata dengan 4 prasetel sampel (Organik, Kamera Lama, Deepfake Tanpa Izin, Deepfake Metadata Dilucuti JPEG Q=75) serta simulator langsung Generate Organic, Generate AI, & Strip Metadata.",
    icon: Newspaper,
    accent: "border-sky-200 hover:border-sky-400",
    iconBg: "bg-sky-50 text-sky-700 border-sky-200",
    cta: "Buka Feed PSE",
  },
  {
    href: "/saman",
    step: "LAYAR 3 · PILAR 3",
    title: "Dashboard Audit SAMAN 2.0",
    subtitle: "Bukti Ganda Paralel · Putusan MK 311/PUU-XXIV/2026 · SLA 4 Jam",
    description:
      "Panel berdampingan Jalur 1 (C2PA/TrustMark/Metadata AI) vs Jalur 2 (Neural SwinV2 ONNX + Forensik Sinyal + latensi ms), pratinjau Berita Acara MK 311, eksekusi Rapid-Takedown & blokir hash, serta tab Counter-Notice 1 × 24 jam.",
    icon: Gavel,
    accent: "border-red-200 hover:border-red-400",
    iconBg: "bg-red-50 text-red-700 border-red-200",
    cta: "Buka Dashboard SAMAN 2.0",
  },
];

export default function HomePage() {
  return (
    <div className="space-y-8">
      {/* Hero Banner */}
      <section className="rounded-2xl border border-slate-200 bg-white p-7 shadow-sm sm:p-10">
        <div className="max-w-3xl space-y-4">
          <div className="inline-flex flex-wrap items-center gap-2 rounded-full border border-emerald-200 bg-emerald-50 px-3 py-1 text-xs font-semibold text-emerald-800">
            <ShieldCheck className="h-3.5 w-3.5" />
            <span>Kedaulatan Identitas Biometrik &amp; Audit Konstitusional Media</span>
          </div>
          <h1 className="text-3xl font-extrabold tracking-tight text-slate-900 sm:text-4xl">
            SOVEREIGN-ID{" "}
            <span className="text-emerald-700">PoC / MVP Console</span>
          </h1>
          <p className="text-sm leading-relaxed text-slate-600 sm:text-base">
            Prototipe terintegrasi berbasis kriptografi nyata:{" "}
            <strong className="text-slate-900">Fuzzy Extractor BCH</strong> &amp;{" "}
            <strong className="text-slate-900">Schnorr ZKP</strong> tanpa biometrik mentah di
            server, <strong className="text-slate-900">Dual-Binding C2PA JUMBF + TrustMark</strong>{" "}
            tahan pelucutan metadata JPEG Q=75, serta{" "}
            <strong className="text-slate-900">SAMAN 2.0 Constitutional Audit Engine</strong> yang
            mematuhi Putusan MK Nomor 311/PUU-XXIV/2026.
          </p>
          <div className="flex flex-wrap gap-3 pt-2">
            <Link
              href="/vault"
              className="inline-flex items-center gap-2 rounded-xl bg-slate-900 px-5 py-2.5 text-xs font-bold text-white shadow-sm transition hover:bg-slate-800"
            >
              <Lock className="h-3.5 w-3.5 text-emerald-400" />
              <span>Layar 1 · Biometric Vault</span>
            </Link>
            <Link
              href="/feed"
              className="inline-flex items-center gap-2 rounded-xl bg-emerald-600 px-5 py-2.5 text-xs font-bold text-white shadow-sm transition hover:bg-emerald-700"
            >
              <span>Layar 2 · Uji Feed PSE (4 Sampel)</span>
              <ArrowRight className="h-4 w-4" />
            </Link>
            <Link
              href="/saman"
              className="inline-flex items-center gap-2 rounded-xl border border-slate-300 bg-white px-5 py-2.5 text-xs font-bold text-slate-800 transition hover:border-slate-400 hover:bg-slate-50"
            >
              <Gavel className="h-3.5 w-3.5 text-red-600" />
              <span>Layar 3 · Dashboard SAMAN 2.0</span>
            </Link>
          </div>
        </div>
      </section>

      {/* 3 Pillars Cards */}
      <section className="grid gap-5 md:grid-cols-3">
        {PILLARS.map((p) => {
          const Icon = p.icon;
          return (
            <Link
              key={p.href}
              href={p.href}
              className={`group flex flex-col justify-between rounded-2xl border bg-white p-6 shadow-sm transition hover:shadow-md ${p.accent}`}
            >
              <div className="space-y-3">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-[10px] font-bold tracking-widest text-slate-500">
                    {p.step}
                  </span>
                  <div
                    className={`flex h-9 w-9 items-center justify-center rounded-xl border transition group-hover:scale-105 ${p.iconBg}`}
                  >
                    <Icon className="h-4 w-4" />
                  </div>
                </div>
                <h2 className="text-lg font-bold text-slate-900">{p.title}</h2>
                <p className="font-mono text-[11px] text-slate-500">{p.subtitle}</p>
                <p className="text-xs leading-relaxed text-slate-600">{p.description}</p>
              </div>
              <div className="mt-6 inline-flex items-center gap-1.5 text-xs font-bold text-emerald-700 transition-all group-hover:gap-2.5">
                <span>{p.cta}</span>
                <ArrowRight className="h-3.5 w-3.5" />
              </div>
            </Link>
          );
        })}
      </section>

      {/* Strict 3-Color Decision Matrix Reference */}
      <section className="rounded-2xl border border-slate-200 bg-white p-6 shadow-sm">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Layers className="h-4 w-4 text-sky-700" />
            <h2 className="text-sm font-bold uppercase tracking-wider text-slate-900">
              Matriks Klasifikasi Ketat 3 Warna (Zero-Trust · Tanpa Kategori Undefined)
            </h2>
          </div>
          <span className="font-mono text-[11px] text-slate-500">
            Dual Linked Evidence Paths · NIST AI 100-4
          </span>
        </div>

        <div className="grid gap-4 md:grid-cols-3">
          <div className="space-y-2.5 rounded-xl border border-emerald-200 bg-emerald-50/70 p-4">
            <StatusBadge color="GREEN" compact />
            <p className="text-xs leading-relaxed text-emerald-950">
              Manifes C2PA JUMBF valid, rantai X.509 perangkat tepercaya &amp; TSA valid,{" "}
              <code className="rounded bg-white px-1 font-mono text-[11px] font-semibold">
                trainedAlgorithmicMedia == false
              </code>
              , <strong>DAN</strong> skor forensik Jalur 2{" "}
              <code className="rounded bg-white px-1 font-mono text-[11px] font-semibold">
                &lt; 0.50
              </code>
              .
            </p>
          </div>
          <div className="space-y-2.5 rounded-xl border border-amber-200 bg-amber-50/70 p-4">
            <StatusBadge color="YELLOW" compact />
            <p className="text-xs leading-relaxed text-amber-950">
              Prinsip <strong>Zero-Trust</strong>: kamera lama tanpa C2PA/watermark atau metadata
              terlucuti tanpa pemulihan, <strong>DAN</strong> skor Jalur 2{" "}
              <code className="rounded bg-white px-1 font-mono text-[11px] font-semibold">
                &lt; 0.75
              </code>
              . Pelucutan metadata tidak pernah menghasilkan Hijau.
            </p>
          </div>
          <div className="space-y-2.5 rounded-xl border border-red-200 bg-red-50/70 p-4">
            <StatusBadge color="RED" compact />
            <p className="text-xs leading-relaxed text-red-950">
              Cocok{" "}
              <code className="rounded bg-white px-1 font-mono text-[11px] font-semibold">
                blocked_hashes
              </code>
              , AI tanpa token ZKP{" "}
              <code className="rounded bg-white px-1 font-mono text-[11px] font-semibold">
                cawg.identity
              </code>{" "}
              (utuh/pulih TrustMark), atau forensik Jalur 2{" "}
              <code className="rounded bg-white px-1 font-mono text-[11px] font-semibold">
                ≥ 0.75
              </code>
              . Karantina + MK 311 + SLA 4 jam.
            </p>
          </div>
        </div>
      </section>
    </div>
  );
}

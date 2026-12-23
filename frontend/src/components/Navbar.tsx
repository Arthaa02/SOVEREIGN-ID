"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";
import { Fingerprint, Gavel, Newspaper, Radio, ShieldCheck } from "lucide-react";
import { fetchHealth } from "@/lib/api";
import type { HealthResponse } from "@/lib/types";

const NAV_ITEMS = [
  { href: "/", label: "Beranda", icon: ShieldCheck },
  { href: "/vault", label: "Layar 1 · Vault", icon: Fingerprint },
  { href: "/feed", label: "Layar 2 · Feed PSE", icon: Newspaper },
  { href: "/saman", label: "Layar 3 · SAMAN 2.0", icon: Gavel },
];

export function Navbar() {
  const pathname = usePathname();
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [offline, setOffline] = useState(false);

  useEffect(() => {
    let active = true;
    fetchHealth()
      .then((h) => {
        if (active) {
          setHealth(h);
          setOffline(false);
        }
      })
      .catch(() => {
        if (active) setOffline(true);
      });
    return () => {
      active = false;
    };
  }, []);

  return (
    <header className="sticky top-0 z-40 border-b border-slate-200 bg-white/95 backdrop-blur-md">
      <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-4 py-3 sm:px-6">
        <Link href="/" className="group flex items-center gap-2.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-xl border border-emerald-200 bg-emerald-50 text-emerald-700 shadow-sm transition group-hover:bg-emerald-100">
            <ShieldCheck className="h-5 w-5" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <span className="text-sm font-extrabold tracking-tight text-slate-900">
                SOVEREIGN-ID
              </span>
              <span className="rounded-md border border-slate-200 bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-slate-600">
                PoC/MVP
              </span>
            </div>
            <p className="text-[11px] text-slate-500">
              ISO/IEC 24745 · C2PA Dual-Binding · SAMAN 2.0
            </p>
          </div>
        </Link>

        <nav className="flex flex-wrap items-center gap-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive =
              item.href === "/" ? pathname === "/" : pathname?.startsWith(item.href);
            return (
              <Link
                key={item.href}
                href={item.href}
                className={`flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
                  isActive
                    ? "border border-slate-900 bg-slate-900 text-white shadow-sm"
                    : "border border-transparent text-slate-600 hover:border-slate-200 hover:bg-slate-100 hover:text-slate-900"
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
                <span>{item.label}</span>
              </Link>
            );
          })}
        </nav>

        <div className="flex flex-wrap items-center gap-1.5">
          <span
            title="Sertifikat X.509 PSrE Induk BSSN disimulasikan melalui Root CA lokal (OpenSSL)"
            className="rounded-md border border-sky-200 bg-sky-50 px-2 py-0.5 font-mono text-[10px] font-semibold text-sky-800"
          >
            {health?.sandbox_badges.psre_mode ?? "LOCAL_PSRE_SIMULATION"}
          </span>
          <span
            title="Stempel waktu RFC 3161 TSA disimulasikan secara kriptografis oleh backend lokal"
            className="rounded-md border border-indigo-200 bg-indigo-50 px-2 py-0.5 font-mono text-[10px] font-semibold text-indigo-800"
          >
            {health?.sandbox_badges.tsa_mode ?? "LOCAL_TSA_SIMULATION"}
          </span>
          <span
            title={
              offline
                ? "Tidak dapat menjangkau endpoint /api/health"
                : `API Aktif · Database: ${health?.database_backend ?? "terhubung"}`
            }
            className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 font-mono text-[10px] font-semibold ${
              offline
                ? "border-red-200 bg-red-50 text-red-700"
                : "border-emerald-200 bg-emerald-50 text-emerald-800"
            }`}
          >
            <Radio className="h-2.5 w-2.5" />
            {offline ? "API OFFLINE" : "API ONLINE"}
          </span>
        </div>
      </div>
    </header>
  );
}

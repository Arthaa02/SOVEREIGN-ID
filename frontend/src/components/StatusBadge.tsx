import { AlertTriangle, CheckCircle2, ShieldAlert } from "lucide-react";
import type { AuditStatusColor } from "@/lib/types";

interface StatusBadgeProps {
  color: AuditStatusColor;
  quarantined?: boolean;
  compact?: boolean;
  onClick?: () => void;
  title?: string;
}

const CONFIG: Record<
  AuditStatusColor,
  {
    shortLabel: string;
    fullLabel: string;
    classes: string;
    Icon: typeof CheckCircle2;
  }
> = {
  GREEN: {
    shortLabel: "HIJAU · Organik Terverifikasi",
    fullLabel: "HIJAU — Organik / Asli Terverifikasi",
    classes:
      "border-emerald-700 bg-emerald-600 text-white shadow-sm shadow-emerald-900/20",
    Icon: CheckCircle2,
  },
  YELLOW: {
    shortLabel: "KUNING · Tidak Dapat Terdeteksi",
    fullLabel: "KUNING — Tidak Dapat Terdeteksi (Zero-Trust)",
    classes:
      "border-amber-600 bg-amber-500 text-slate-950 shadow-sm shadow-amber-900/20",
    Icon: AlertTriangle,
  },
  RED: {
    shortLabel: "MERAH · Deepfake — Dikarantina",
    fullLabel: "MERAH — Terdeteksi Deepfake — Dikarantina",
    classes: "border-red-700 bg-red-600 text-white shadow-sm shadow-red-900/20",
    Icon: ShieldAlert,
  },
};

export function StatusBadge({
  color,
  quarantined,
  compact = false,
  onClick,
  title,
}: StatusBadgeProps) {
  const isRestoredRed = color === "RED" && quarantined === false;
  const cfg = isRestoredRed
    ? {
        shortLabel: "MERAH · Dipulihkan (Counter-Notice)",
        fullLabel: "MERAH — Dipulihkan via Counter-Notice",
        classes:
          "border-rose-600 bg-rose-100 text-rose-950 shadow-sm shadow-rose-900/10",
        Icon: CheckCircle2,
      }
    : CONFIG[color];
  const Icon = cfg.Icon;
  const baseClass = `inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-bold tracking-wide transition ${cfg.classes}`;

  if (onClick) {
    return (
      <button
        type="button"
        onClick={onClick}
        title={title ?? "Klik untuk membuka modal Content Credentials"}
        className={`${baseClass} cursor-pointer hover:brightness-110 active:scale-[0.98]`}
      >
        <Icon className="h-3.5 w-3.5 shrink-0" />
        <span>{compact ? cfg.shortLabel : cfg.fullLabel}</span>
      </button>
    );
  }

  return (
    <span className={baseClass} title={title}>
      <Icon className="h-3.5 w-3.5 shrink-0" />
      <span>{compact ? cfg.shortLabel : cfg.fullLabel}</span>
    </span>
  );
}

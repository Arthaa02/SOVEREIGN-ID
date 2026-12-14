import type { Metadata } from "next";
import "./globals.css";
import { Navbar } from "@/components/Navbar";

export const metadata: Metadata = {
  title: "SOVEREIGN-ID · Sovereign Biometric Identity & SAMAN 2.0",
  description:
    "Prototipe perlindungan identitas biometrik (ISO/IEC 24745:2022), C2PA Dual-Binding Watermarking (TrustMark), dan SAMAN 2.0 Constitutional Audit Engine (Putusan MK 311/PUU-XXIV/2026).",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="id">
      <body className="subtle-grid font-sans antialiased text-slate-900 selection:bg-emerald-200 selection:text-emerald-950">
        <Navbar />
        <main className="mx-auto max-w-7xl px-4 py-8 sm:px-6">{children}</main>
      </body>
    </html>
  );
}

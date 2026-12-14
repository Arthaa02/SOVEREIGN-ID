# SOVEREIGN-ID — Technical Specification (PoC / MVP)

## 1. Project Overview & Scope
SOVEREIGN-ID (*Sovereign Biometric Identity*) adalah prototipe sistem perlindungan identitas biometrik dan verifikasi keaslian media berbasis tiga pilar:
1. **Sovereign Biometric Vault (Perangkat Lokal):** Proteksi templat biometrik sesuai ISO/IEC 24745:2022 menggunakan *Fuzzy Extractor* (kode koreksi kesalahan BCH), *Zero-Knowledge Proofs* (ZKP), dan W3C DID/VC 2.0 tanpa menyimpan biometrik mentah di server.
2. **Mandatory Dual-Binding Watermarking C2PA:** Penandatanganan kriptografis hulu (*Hard Binding* JUMBF/C2PA + `cawg.identity` v1.3) yang dipadukan dengan tanda air neural tak kasatmata (*Soft Binding* menggunakan TrustMark) serta pemulihan metadata lewat `POST /api/matches/byContent`.
3. **SAMAN 2.0 Constitutional Audit Engine:** Audit paralel dua jalur bukti independen (*Dual Linked Evidence Paths* mengacu NIST AI 100-4) untuk menetapkan klasifikasi 3 warna (**Hijau**, **Kuning**, **Merah**), menerbitkan notifikasi alasan hukum tertulis (Putusan MK Nomor 311/PUU-XXIV/2026), mengeksekusi *rapid-takedown* (SLA 4 jam untuk kategori darurat + deduplikasi hash), dan menyediakan kanal *counter-notice* 1 x 24 jam.

### MVP Scope (Nyata vs. Simulasi Sandbox)
- **Modalitas Tahap 1 (Wajib Berjalan Penuh):** Citra digital (JPEG/PNG). Dukungan Audio (AudioSeal) dan Video (Video Seal) disiapkan sebagai *adapter interface* yang dapat diperluas pada Tahap 2.
- **Eksekusi Nyata:** Ekstraksi *face embedding* lokal, *Fuzzy Extractor* (BCH), ZKP Prover/Verifier, penandatanganan & validasi C2PA JUMBF, penyematan & ekstraksi TrustMark (*soft binding*), Registri Resolusi *Soft-Binding*, deteksi forensik sinyal Jalur 2, audit paralel `asyncio.gather`, pencocokan hash deduplikasi, dan 3 layar antarmuka web.
- **Simulasi Sandbox Lokal:** Sertifikat X.509 PSrE Induk BSSN & perangkat perekam tepercaya disimulasikan via *self-signed* Root CA lokal (OpenSSL); stempel waktu RFC 3161 TSA disimulasikan melalui penanda waktu kriptografis backend lokal (`LOCAL_PSRE_SIMULATION`, `LOCAL_TSA_SIMULATION`).

---

## 2. Tech Stack & Directory Layout
- **Backend:** Python 3.10/3.11, FastAPI, Uvicorn, Pydantic v2, SQLAlchemy + PostgreSQL (atau SQLite untuk *dev* lokal cepat; mendukung koneksi Supabase PostgreSQL via `DATABASE_URL`).
- **Biometrics & Cryptography:** `facenet-pytorch` atau `insightface`, `galois` atau `bchlib`, protokol ZKP (Schnorr/Pedersen ECC via `ecdsa`/`py_ecc`), `cryptography` (X.509/COSE).
- **Provenance & Watermarking:** `c2pa-python`, `trustmark` (MIT), `Pillow`, `opencv-python`, `imagehash`.
- **Signal Forensics (Path 2):** PyTorch + analisis spektral FFT & DCT.
- **Frontend:** Next.js (App Router, TypeScript) + Tailwind CSS.

```text
sovereign-id/
├── docs/
│   ├── SPEC.md
│   └── ANTIGRAVITY_RULES.md
├── certs/                       # Root CA lokal, sertifikat perangkat & penyedia AI (OpenSSL)
├── samples/                     # 4 berkas uji standar (01..04)
├── scripts/
│   ├── generate_certs.sh        # Generator X.509 lokal (simulasi PSrE)
│   ├── generate_certs.ps1       # Generator X.509 lokal (PowerShell Windows)
│   └── generate_samples.py      # Generator 4 skenario uji
├── backend/
│   ├── app/
│   │   ├── main.py
│   │   ├── config.py
│   │   ├── db/
│   │   │   ├── database.py
│   │   │   └── models.py
│   │   ├── schemas/
│   │   │   └── contracts.py
│   │   ├── modules/
│   │   │   ├── vault_zkp.py
│   │   │   ├── c2pa_service.py
│   │   │   ├── watermark.py
│   │   │   ├── forensics.py
│   │   │   └── saman_engine.py
│   │   └── routers/
│   │       ├── vault.py
│   │       ├── provider.py
│   │       ├── pse.py
│   │       └── saman.py
│   ├── tests/
│   │   ├── test_vault_zkp.py
│   │   ├── test_c2pa_watermark.py
│   │   └── test_saman_e2e.py
│   ├── .env.example
│   └── requirements.txt
└── frontend/
    └── src/app/
        ├── page.tsx
        ├── vault/page.tsx
        ├── feed/page.tsx
        └── saman/page.tsx
```

---

## 3. Database Schema (Zero Raw Biometrics)
Database **TIDAK BOLEH** menyimpan foto wajah mentah, audio mentah, atau vektor *embedding* biometrik mentah.
Tabel wajib:
1. `vault_identities` (`id`, `did`, `display_alias`, `public_key_pem`, `helper_string_b64`, `biometric_commitment`, `vc_json`, `revoked`, `created_at`)
2. `consent_tokens` (`token_id`, `subject_did`, `scope`, `zkp_proof_json`, `expires_at`, `used`, `created_at`)
3. `soft_binding_registry` (`id`, `manifest_id`, `alg`, `watermark_value`, `content_sha256`, `perceptual_hash`, `manifest_json`, `created_at`; index `idx_soft_binding_lookup(alg, watermark_value)`)
4. `media_audits` (`audit_id`, `filename`, `uploader_handle`, `file_sha256`, `perceptual_hash`, `status_color IN ('GREEN','YELLOW','RED')`, `status_label`, `path1_c2pa_json`, `path2_forensics_json`, `audit_latency_ms`, `quarantined`, `created_at`)
5. `takedown_cases` (`case_id`, `audit_id`, `reporter_type`, `category`, `sla_hours`, `sla_deadline`, `mk311_notice_json`, `notice_sent_at`, `takedown_status`, `counter_notice_reason`, `counter_notice_deadline`, `created_at`)
6. `blocked_hashes` (`id`, `file_sha256`, `perceptual_hash`, `source_case_id`, `created_at`)

---

## 4. Core JSON & API Contracts
- **A. `cawg.identity` v1.3 Assertion:** `label: "cawg.identity"`, `signer_payload` (`referenced_assertions`, `sig_type: "cawg.x509.cose"`, `role: "biometric_subject_consent"`), `credential_type: "application/vc"`, `subject_did`, `zkp_consent_proof` (`protocol`, `commitment`, `challenge`, `response`, `token_id`, `expires_at`).
- **B. Soft-Binding Resolution API (`POST /api/matches/byContent`):** Request `{alg, hintAlg, hintValue}` -> Response `{matched, manifestId, endpoint, recoveredManifest}`.
- **C. Backend Endpoints (FastAPI):** `/api/vault/enroll`, `/api/vault/consent-token`, `/api/vault/revoke/{did}`, `/api/provider/sign-organic`, `/api/provider/sign-ai`, `/api/matches/byContent`, `/api/pse/upload`, `/api/saman/report`, `/api/saman/cases`, `/api/saman/cases/{case_id}/takedown`, `/api/saman/cases/{case_id}/counter-notice`.

---

## 5. Exact 3-Color Decision Matrix (Strict Enum: `GREEN`, `YELLOW`, `RED`)
- **`GREEN`** (Organik / Asli Terverifikasi): Path 1 valid (manifes JUMBF utuh/pulih, rantai X.509 perangkat tepercaya & TSA valid, `trainedAlgorithmicMedia == false`, `cawg.identity` valid jika ada) **DAN** Path 2 `forensic_fake_score < 0.50`.
- **`RED`** (Terdeteksi Deepfake): Salah satu terpenuhi: (a) cocok `blocked_hashes`; (b) Path 1 mendeteksi `trainedAlgorithmicMedia == true` tanpa token ZKP `cawg.identity` sah; (c) JUMBF terlucuti tetapi pulih via `POST /api/matches/byContent` sebagai AI tanpa izin; (d) Path 2 `forensic_fake_score >= 0.75`.
- **`YELLOW`** (Tidak Dapat Terdeteksi): Prinsip Zero-Trust — tidak memenuhi `GREEN` maupun `RED` (penghapusan metadata/watermark tidak pernah menghasilkan `GREEN`).

---

## 6. Mandatory 4 Test Scenarios (`samples/`)
1. `01_organic_signed.jpg` -> `GREEN`
2. `02_legacy_unverified.jpg` -> `YELLOW`
3. `03_deepfake_unauth.jpg` -> `RED` + MK 311 notice + SLA 4 jam
4. `04_deepfake_stripped.jpg` -> salinan `03` tanpa EXIF/JUMBF & JPEG Q=75 -> dipulihkan via TrustMark + `/api/matches/byContent` -> `RED`

---

## 7. Frontend 3 Demo Screens
1. `/vault` — Sovereign Biometric Vault (Mobile-first Card)
2. `/feed` — PSE Social Media Feed + 3-Color Badges + Content Credentials Modal
3. `/saman` — Dashboard Audit SAMAN 2.0 (Bukti Ganda, MK 311, SLA 4 Jam, Blokir Hash, Counter-Notice 1 x 24 Jam)

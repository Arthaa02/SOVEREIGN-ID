# SOVEREIGN-ID — Sovereign Biometric Identity (PoC / MVP)

Prototipe sistem perlindungan identitas biometrik dan verifikasi keaslian media berbasis tiga pilar kriptografi dan tata kelola konstitusional:

1. **Pilar 1 — Sovereign Biometric Vault (ISO/IEC 24745:2022):** Ekstraksi *face embedding* 512-d (`facenet-pytorch`) 100% di RAM → *Fuzzy Extractor* kode koreksi kesalahan BCH (`galois.BCH(255, 21, t=55)` 4 blok, *cancelable BioHash*) → *Non-Interactive Schnorr Zero-Knowledge Proof* (NIST P-256) + W3C DID/VC 2.0. **Zero Raw Biometrics:** server tidak pernah menyimpan foto wajah, audio mentah, NIK, atau vektor *embedding* ke basis data, disk, maupun log.
2. **Pilar 2 — Mandatory Dual-Binding Watermarking C2PA:** Penandatanganan kriptografis hulu *Hard Binding* C2PA JUMBF (`c2pa-python`, ES256, rantai X.509 lokal + `cawg.identity` v1.3, mendukung C2PA v1/v2 eksternal & metadata AI tertanam XMP/EXIF/PNG) dipadukan dengan tanda air neural tak kasatmata *Soft Binding* (`trustmark` model `Q`, skema BCH 100-bit `BCH_SUPER`) serta Registri Resolusi *Soft-Binding* (`POST /api/matches/byContent`) yang memulihkan manifes meskipun metadata EXIF/JUMBF dihapus total dan dikompresi ulang JPEG Q=75. (Tahap 1 aktif penuh untuk citra JPEG/PNG/WebP; *adapter interface* Tahap 2 `AudioSealAdapter` & `VideoSealAdapter` tersedia di `watermark.py`.)
3. **Pilar 3 — SAMAN 2.0 Constitutional Audit Engine:** Audit paralel *Dual Linked Evidence Paths* (`asyncio.gather` + `asyncio.to_thread`, mengacu NIST AI 100-4) yang menggabungkan Jalur 1 (Provenans C2PA / *Soft-Binding* / Metadata AI internal) dan Jalur 2 (Forensik Neural & Sinyal independen: **SwinV2 ONNX terkalibrasi** dengan *JPEG-normalized dual-view*, 2D FFT, blok 8×8 DCT, PyTorch SRM, noise residu, & ELA) untuk menetapkan klasifikasi ketat **3 warna (`GREEN`, `YELLOW`, `RED`)**, menerbitkan Berita Acara Alasan Hukum Tertulis (Putusan MK Nomor 311/PUU-XXIV/2026) secara simultan ke PSE dan pengunggah sebelum *takedown*, mengeksekusi *rapid-takedown* SLA 4 jam + deduplikasi hash (`SHA-256` & `pHash` Hamming `≤ 5`), serta menyediakan kanal *Counter-Notice* 1 × 24 jam.

> **Deployment Produksi Live (Vercel Services + Neon PostgreSQL):** `https://sovereign-id-seven.vercel.app` (Frontend Next.js + Backend FastAPI Container via `vercel.json` & `backend/Dockerfile.vercel`).
>
> **Pengungkapan Simulasi Sandbox Lokal:** Sertifikat X.509 PSrE Induk BSSN (`LOCAL_PSRE_SIMULATION`) dan stempel waktu RFC 3161 TSA (`LOCAL_TSA_SIMULATION`) disimulasikan melalui Root CA OpenSSL lokal di folder `certs/`. Kedua label simulasi ini ditampilkan secara eksplisit pada respons API dan bilah atas UI.

---

## Struktur Repositori

```text
sovereign-id/
├── docs/
│   ├── SPEC.md                        # Spesifikasi teknis tunggal (7 bagian)
│   └── ANTIGRAVITY_RULES.md           # 6 aturan ketat privasi, kriptografi & MK 311
├── certs/                             # Rantai X.509 lokal (*.key diabaikan oleh .gitignore)
├── samples/                           # 4 berkas uji standar (01..04)
├── scripts/
│   ├── generate_certs.ps1             # Generator sertifikat X.509 lokal (Windows PowerShell)
│   ├── generate_certs.sh              # Generator sertifikat X.509 lokal (Linux/macOS/Git Bash)
│   └── generate_samples.py            # Generator 4 skenario uji + pendaftaran soft_binding_registry
├── backend/
│   ├── app/
│   │   ├── main.py                    # FastAPI entrypoint + CORS (http://localhost:3000)
│   │   ├── config.py                  # Pydantic Settings (SQLite default / PostgreSQL DATABASE_URL)
│   │   ├── db/
│   │   │   ├── database.py            # Engine, SessionLocal, init_db()
│   │   │   └── models.py              # 6 tabel ORM (Zero Raw Biometrics, CHECK 3 warna)
│   │   ├── schemas/contracts.py       # Kontrak Pydantic v2 (cawg.identity, byContent, MK 311)
│   │   ├── modules/
│   │   │   ├── vault_zkp.py           # FaceNet RAM-only + BCH Fuzzy Extractor + Schnorr ZKP + VC 2.0
│   │   │   ├── watermark.py           # TrustMark BCH 100-bit + SHA-256/pHash + AudioSeal/VideoSeal interface
│   │   │   ├── c2pa_service.py        # sign_organic, sign_ai_dual_binding, verify_manifest_or_recover
│   │   │   ├── forensics.py           # Jalur 2 independen: SwinV2 ONNX + FFT, DCT, PyTorch SRM, Noise, ELA
│   │   │   └── saman_engine.py        # asyncio.gather, Matriks 3 Warna, MK 311, SLA 4 jam, deduplikasi
│   │   └── routers/
│   │       ├── vault.py               # /api/vault/*
│   │       ├── provider.py            # /api/provider/*, /api/matches/byContent, /api/registry/manifests/*
│   │       ├── pse.py                 # /api/pse/upload, /api/pse/audits, /api/samples/*
│   │       └── saman.py               # /api/saman/*
│   ├── tests/
│   │   ├── test_vault_zkp.py
│   │   ├── test_c2pa_watermark.py
│   │   └── test_saman_e2e.py
│   ├── Dockerfile.vercel              # OCI container backend untuk Vercel Services (pre-cache model ML & PKI)
│   ├── bootstrap_sandbox.py           # Inisialisasi PKI sandbox, bobot SwinV2/TrustMark/FaceNet & 4 sampel
│   ├── .env.example
│   └── requirements.txt
├── vercel.json                        # Konfigurasi multi-service Vercel (frontend Next.js + backend container)
└── frontend/
    └── src/app/
        ├── page.tsx                   # Beranda & navigasi 3 pilar
        ├── vault/page.tsx             # Layar 1: Sovereign Biometric Vault (Mobile-first Card)
        ├── feed/page.tsx              # Layar 2: Feed PSE, 4 Prasetel, Simulator & Modal Content Credentials
        └── saman/page.tsx             # Layar 3: Dashboard Audit SAMAN 2.0 (Dual Evidence, MK 311, SLA, Counter-Notice)
```

---

## Prasyarat

- **Python 3.11** (disarankan lewat [`uv`](https://docs.astral.sh/uv/) atau `venv`)
- **Node.js 20+** & **npm 10+**
- **OpenSSL 3.x** (di Windows sudah tersedia otomatis bila Git for Windows terpasang di `C:\Program Files\Git\usr\bin\openssl.exe`)

---

## Langkah Instalasi

### 1. Siapkan Environment Backend (Python 3.11)
```powershell
# Dari root proyek (misal: c:\SOVEREIGN ID)
uv venv .\backend\.venv --python 3.11
uv pip install --python .\backend\.venv\Scripts\python.exe -r .\backend\requirements.txt --extra-index-url https://download.pytorch.org/whl/cpu
```

Salin berkas konfigurasi environment:
```powershell
Copy-Item .\backend\.env.example .\backend\.env
```
> Secara default proyek menggunakan SQLite (`backend/sovereign_id.db`) untuk pengembangan cepat. Untuk beralih ke **PostgreSQL / Supabase**, cukup ubah nilai `DATABASE_URL` di `.env`.

### 2. Generate Rantai Sertifikat X.509 Lokal (Simulasi PSrE & TSA)
**Windows PowerShell:**
```powershell
.\scripts\generate_certs.ps1
```
**Linux / macOS / Git Bash:**
```bash
bash ./scripts/generate_certs.sh
```
Skrip menghasilkan `certs/psre_root_ca.crt/.key`, `certs/trusted_camera.crt/.key`, `certs/ai_provider.crt/.key`, dan `certs/local_tsa.crt/.key` beserta rantai `*_chain.pem` dan langsung memverifikasinya via `openssl verify`.

### 3. Generate 4 Berkas Uji Standar (`samples/`)
```powershell
$env:PYTHONPATH = "$PWD\backend"
.\backend\.venv\Scripts\python.exe .\scripts\generate_samples.py
```
Skrip ini membuat 4 skenario uji di `samples/` dan mendaftarkan *soft-binding* `03_deepfake_unauth.jpg` ke tabel `soft_binding_registry`:
1. `samples/01_organic_signed.jpg` → **`GREEN`**
2. `samples/02_legacy_unverified.jpg` → **`YELLOW`**
3. `samples/03_deepfake_unauth.jpg` → **`RED`**
4. `samples/04_deepfake_stripped.jpg` (salinan `03` yang EXIF/JUMBF-nya dihapus total & dikompresi ulang JPEG Q=75) → **`RED`** (dipulihkan melalui TrustMark + `POST /api/matches/byContent`)

### 4. Siapkan Environment Frontend (Next.js)
```powershell
Set-Location .\frontend
npm install
```
Pastikan `frontend/.env.local` berisi:
```env
NEXT_PUBLIC_API_BASE_URL=http://localhost:8000
```

---

## Menjalankan Aplikasi End-to-End

Buka **2 terminal terpisah**:

**Terminal 1 — Backend FastAPI (Port `8000`):**
```powershell
Set-Location .\backend
.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000 --reload
```
Cek kesehatan API: `http://127.0.0.1:8000/api/health` · Dokumentasi Swagger: `http://127.0.0.1:8000/docs`

**Terminal 2 — Frontend Next.js (Port `3000`):**
```powershell
Set-Location .\frontend
npm run dev
```
Akses antarmuka web di **`http://localhost:3000`**.

---

## Menjalankan Pengujian Otomatis & Build

```powershell
# 1. Seluruh suite pytest backend (Pilar 1, Pilar 2, Pilar 3 E2E)
$env:PYTHONPATH = "$PWD\backend"
.\backend\.venv\Scripts\pytest.exe -v .\backend\tests

# 2. TypeScript strict check & production build frontend
Set-Location .\frontend
npm run typecheck
npm run build
```

---

## Panduan Urutan Skenario Demo (untuk Pengambilan *Screenshot* Prototipe Esai)

Gunakan urutan berikut agar seluruh bukti alur kerja 3 pilar tertangkap rapi untuk ilustrasi esai/laporan:

### Tahap A — Beranda & Arsitektur (`http://localhost:3000/`)
- **Screenshot 1 (Ikhtisar Sistem):** Tampilkan kartu 3 pilar, Matriks Klasifikasi Ketat 3 Warna (*Zero-Trust*), serta lencana `LOCAL_PSRE_SIMULATION` & `LOCAL_TSA_SIMULATION` di header.

### Tahap B — Layar 1: Sovereign Biometric Vault (`http://localhost:3000/vault`)
1. Pada panel kanan (*Enrolmen Wajah Lokal*), klik **Muat Foto Sampel Uji** (atau unggah foto wajah) lalu klik **Daftar & Bangkitkan DID**.
2. **Screenshot 2 (Kartu Vault Mobile-First):** Tangkap kartu kiri yang menampilkan status **`DID Aktif — Enkripsi Lokal ISO/IEC 24745:2022 — Simulasi PSrE Induk`**, DID `did:sovereign:id:...`, komitmen SHA-256, dan klik **Lihat W3C VC 2.0** jika ingin menampilkan kredensial W3C.
3. Pada formulir **One-Time ZKP Consent Token**, pilih scope `portrait_edit`, klik **Muat Sampel Wajah**, lalu klik **Buat Token Persetujuan ZKP**.
4. **Screenshot 3 (Bukti Schnorr ZKP):** Tangkap kotak hijau berisi `token_id`, ringkasan bukti ZKP (`protocol`, `commitment`, `challenge`, `response`), jumlah koreksi bit BCH, dan hitung mundur waktu kedaluwarsa.

### Tahap C — Layar 2: Gerbang Distribusi PSE & Lencana 3 Warna (`http://localhost:3000/feed`)
1. Klik tombol **Uji Semua 4 Sampel** (atau jalankan satu per satu tombol prasetel `01_organic_signed.jpg` s.d. `04_deepfake_stripped.jpg`).
2. **Screenshot 4 (Feed PSE dengan 3 Warna Ketat):** Tangkap linimasa unggahan yang memperlihatkan ketiga status lencana secara berdampingan di sudut kanan atas kartu:
   - `01_organic_signed.jpg` → **HIJAU · Organik Terverifikasi**
   - `02_legacy_unverified.jpg` → **KUNING · Tidak Dapat Terdeteksi**
   - `03_deepfake_unauth.jpg` & `04_deepfake_stripped.jpg` → **MERAH · Deepfake — Dikarantina**
3. Klik langsung lencana **MERAH** pada kartu `04_deepfake_stripped.jpg` (atau klik **Content Credentials (cr)**).
4. **Screenshot 5 (Modal Content Credentials — Pemulihan Soft-Binding):** Tangkap modal pop-up yang menunjukkan:
   - Penjelasan singkat makna warna Merah
   - **Jalur 1:** `Manifes JUMBF C2PA: Tidak Ada / Terlucuti`, tetapi **`TrustMark Soft-Binding: Pulih via /matches/byContent`** dengan `trainedAlgorithmicMedia = TRUE` tanpa izin ZKP
   - **Jalur 2:** Skor Forensik Sinyal independen (FFT, DCT, Noise, PyTorch SRM, ELA) beserta latensi paralel (`ms`).
5. *(Opsional untuk demonstrasi Zero-Trust)* Klik **Generate Organic** (menghasilkan **HIJAU**), lalu klik **Strip Metadata (Q=75)** untuk membuktikan bahwa penghapusan metadata menurunkan status ke **KUNING** (tidak pernah tetap **HIJAU**).

### Tahap D — Layar 3: Dashboard Audit SAMAN 2.0 (`http://localhost:3000/saman`)
1. Pilih kasus `03_deepfake_unauth.jpg` atau `04_deepfake_stripped.jpg` dari antrean kiri.
2. **Screenshot 6 (Dual Linked Evidence Paths & SLA 4 Jam):** Tangkap panel berdampingan **Path 1 (C2PA / Soft-Binding)** vs **Path 2 (Forensik Sinyal + `audit_latency_ms`)** dan kotak *countdown timer* **SLA 4 Jam** real-time.
3. Gulir sedikit ke bawah pada panel yang sama untuk **Screenshot 7 (Berita Acara Putusan MK 311):** Tangkap *Berita Acara Notifikasi Alasan Hukum Digital (Putusan MK Nomor 311/PUU-XXIV/2026)* yang menampilkan penerima simultan (PSE + Pengunggah), stempel waktu kirim, dan dasar hukum tertulis.
4. Klik **Eksekusi Rapid-Takedown & Blokir Salinan Identik** hingga status berubah menjadi `TAKEN_DOWN` dan muncul lencana **`DEDUPLIKASI AKTIF`**. *(Uji ulang dengan mengunggah kembali `03_deepfake_unauth.jpg` di `/feed` untuk melihat indikator `Hash Diblokir` / `EXACT_SHA256`.)*
5. Pindah ke tab **Counter-Notice (1 × 24 Jam)**, klik **Ajukan Counter-Notice (Mulai Timer 1 × 24 Jam)** untuk menampilkan *countdown* 24 jam serta panel adjudikasi **Pulihkan Konten (RESTORE)** / **Pertahankan Takedown**.
6. **Screenshot 8 (Kanal Counter-Notice 1 × 24 Jam):** Tangkap tab keberatan beserta sisa timer 24 jam dan tombol putusan auditor.

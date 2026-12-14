# ANTIGRAVITY AGENT CODING RULES — SOVEREIGN-ID

Every agent modifying or generating code in this repository MUST follow these rules strictly:

## 1. Privacy & Biometric Security (ISO/IEC 24745:2022)
- NEVER save raw uploaded face photos, raw audio recordings, or raw 128-d/512-d biometric embedding vectors into the database, disk storage, or server logs.
- Process raw embeddings strictly in RAM during `/api/vault/enroll` and `/api/vault/consent-token`, immediately discard them after BCH Fuzzy Extractor (`Gen`/`Rep`) finishes, and persist ONLY `did`, `public_key_pem`, `helper_string_b64`, `biometric_commitment`, and `vc_json`.
- Never include NIK or plaintext personally identifiable information (PII) inside `cawg.identity` assertions.

## 2. No Fake / Hardcoded Validation Logic
- NEVER hardcode outcomes based on filename (e.g., `if "deepfake" in filename: return "RED"` is strictly forbidden).
- All 3-color decisions (`GREEN`, `YELLOW`, `RED`) MUST derive dynamically from actual cryptographic verification (C2PA JUMBF / X.509 / `cawg.identity`), actual watermark extraction (`trustmark` -> `POST /matches/byContent`), and actual Path 2 signal forensic scoring.
- Explicitly label only sandbox simulations (`LOCAL_PSRE_SIMULATION`, `LOCAL_TSA_SIMULATION`) in configuration and UI badges.

## 3. Strict 3-Color Status Enforcement
- Allowed status enum values are strictly `GREEN`, `YELLOW`, and `RED`. Do NOT add `BLUE`, `PURPLE`, or `UNDEFINED` states.
- Enforce the Zero-Trust invariant: stripping metadata or watermarks MUST NEVER result in `GREEN`.

## 4. Parallel Audit Architecture & Performance
- Path 1 (C2PA + Soft-Binding Recovery) and Path 2 (Signal Forensics) MUST execute concurrently using `asyncio.gather` (offloading CPU-bound image/model work via `asyncio.to_thread`).
- Measure and return `audit_latency_ms` on every audit response. Do NOT let Path 1 override or alter Path 2's raw score, or vice versa; keep both evidence objects separate inside `media_audits`.

## 5. Constitutional Compliance (Putusan MK No. 311/PUU-XXIV/2026)
- Any `RED` case entering `takedown_cases` MUST generate `mk311_notice_json` (containing legal basis, Path 1 & Path 2 forensic summary, simultaneous recipients: PSE + uploader handle, and `notice_sent_at`) BEFORE changing `takedown_status` to `TAKEN_DOWN`.
- Always expose a functional `counter-notice` endpoint with a 24-hour review deadline.

## 6. Engineering Quality & Verification
- Use clean type annotations (Python type hints + Pydantic v2; TypeScript strict mode on frontend).
- Keep secrets, DB URLs, and certificate paths in `.env` (provide `.env.example`, add `.env` and `certs/*.key` to `.gitignore`).
- Write automated `pytest` tests after every backend phase and execute them in the terminal before declaring a phase complete.
- Do not modify files outside the requested phase without explaining why first.

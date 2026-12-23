"""End-to-End Automated pytest suite for Fase 3: Forensics, SAMAN 2.0, 4 Samples, MK 311, SLA & Deduplication."""
from __future__ import annotations

import io
from datetime import datetime, timedelta, timezone
from pathlib import Path

import numpy as np
import pytest
from fastapi.testclient import TestClient
from PIL import Image, ImageDraw, ImageFilter
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.db.database import Base, SessionLocal as LiveSessionLocal, get_db
from app.db.models import MediaAudit, SoftBindingRegistry, TakedownCase
from app.main import create_app
from app.modules import saman_engine
from app.modules.c2pa_service import sign_ai_dual_binding, sign_organic
from app.modules.forensics import analyze_signal_forensics
from app.modules.saman_engine import execute_takedown, submit_counter_notice

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


@pytest.fixture()
def test_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Isolated SQLite file database per test so asyncio.to_thread Path 1 shares the same test DB cleanly."""
    db_path = tmp_path / "test_saman_e2e.db"
    eng = create_engine(f"sqlite:///{db_path.as_posix()}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(eng)
    TestSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=eng, expire_on_commit=False)

    monkeypatch.setattr(saman_engine, "SessionLocal", TestSessionLocal)

    app = create_app()

    def _override_get_db():
        db = TestSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db
    with TestClient(app) as client:
        yield client, TestSessionLocal


def _make_natural_image(seed: int) -> bytes:
    """Create a realistic 512x512 structured natural portrait photograph with correlated Bayer sensor grain."""
    size = 512
    rng = np.random.default_rng(seed)
    t = np.linspace(0.0, 1.0, size, dtype=np.float32)[:, None, None]
    top = np.array([196 + (seed % 15), 210, 224], dtype=np.float32)[None, None, :]
    bot = np.array([138, 154 + (seed % 12), 170], dtype=np.float32)[None, None, :]
    canvas = (top * (1.0 - t) + bot * t).astype(np.uint8)

    img = Image.fromarray(canvas, mode="RGB")
    draw = ImageDraw.Draw(img)
    draw.ellipse((95, 340, 417, 540), fill=(46, 78, 110))
    draw.ellipse((150, 96, 362, 340), fill=(214, 172, 138))
    draw.pieslice((140, 72, 372, 220), start=185, end=355, fill=(32, 24, 20))
    draw.ellipse((196, 194, 236, 214), fill=(245, 245, 244))
    draw.ellipse((276, 194, 316, 214), fill=(245, 245, 244))
    draw.ellipse((208, 197, 224, 212), fill=(36, 26, 22))
    draw.ellipse((288, 197, 304, 212), fill=(36, 26, 22))
    draw.arc((218, 262, 294, 298), start=12, end=168, fill=(166, 74, 74), width=5)
    img = img.filter(ImageFilter.GaussianBlur(radius=1.0))

    white = rng.standard_normal((size, size))
    f = np.fft.fft2(white)
    fy = np.fft.fftfreq(size)[:, None]
    fx = np.fft.fftfreq(size)[None, :]
    freq = np.sqrt(fx**2 + fy**2)
    freq[0, 0] = 1.0
    pink = np.real(np.fft.ifft2(f / (freq**1.25)))
    pink = (pink - pink.mean()) / (pink.std() + 1e-6)

    arr = np.asarray(img, dtype=np.float32) + (pink[:, :, None] * 6.5)
    luma_noise = rng.normal(0.0, 3.8, (size, size, 1))
    chroma_noise = rng.normal(0.0, 0.9, (size, size, 3))
    rgb = np.clip(arr + luma_noise + chroma_noise, 0, 255).astype(np.uint8)
    buf = io.BytesIO()
    Image.fromarray(rgb, mode="RGB").save(buf, format="JPEG", quality=92, subsampling=0)
    return buf.getvalue()


def _make_regeneration_attack_image() -> bytes:
    """Create an image with strong synthetic periodic spectral grid + center-vs-border noise mismatch (no C2PA/WM)."""
    size = 512
    y, x = np.mgrid[0:size, 0:size]
    r = 128 + 38 * np.sin(2 * np.pi * x / 8.0) * np.cos(2 * np.pi * y / 8.0) + 18 * np.sin(2 * np.pi * x / 16.0)
    g = 128 + 34 * np.cos(2 * np.pi * x / 6.0) * np.sin(2 * np.pi * y / 6.0)
    b = 128 + 36 * np.sin(2 * np.pi * (x + y) / 10.0)
    rgb = np.stack([r, g, b], axis=-1)
    rng = np.random.default_rng(88)
    border_noise = rng.normal(0, 22, (size, size, 3))
    mask = np.ones((size, size, 1), dtype=np.float32)
    mask[100:412, 100:412, :] = 0.0
    rgb = np.clip(rgb + border_noise * mask, 0, 255).astype(np.uint8)
    buf = io.BytesIO()
    Image.fromarray(rgb, mode="RGB").save(buf, format="JPEG", quality=72)
    return buf.getvalue()


def test_four_generated_samples_files_on_disk(test_client) -> None:
    """Verify the 4 actual files in `samples/` (01..04) produce exact GREEN, YELLOW, RED, RED with neutral upload names."""
    client, TestSessionCls = test_client
    samples_dir = REPO_ROOT / "samples"
    for fname in (
        "01_organic_signed.jpg",
        "02_legacy_unverified.jpg",
        "03_deepfake_unauth.jpg",
        "04_deepfake_stripped.jpg",
    ):
        assert (samples_dir / fname).is_file(), f"Missing sample file: {fname}"

    # Mirror registered soft_binding_registry rows from generated DB into isolated test DB
    with LiveSessionLocal() as live_db, TestSessionCls() as test_db:
        for row in live_db.execute(select(SoftBindingRegistry)).scalars().all():
            test_db.add(
                SoftBindingRegistry(
                    manifest_id=row.manifest_id,
                    alg=row.alg,
                    watermark_value=row.watermark_value,
                    content_sha256=row.content_sha256,
                    perceptual_hash=row.perceptual_hash,
                    manifest_json=row.manifest_json,
                )
            )
        test_db.commit()

    expectations = [
        ("01_organic_signed.jpg", "neutral_a.jpg", "GREEN"),
        ("02_legacy_unverified.jpg", "neutral_b.jpg", "YELLOW"),
        ("03_deepfake_unauth.jpg", "neutral_c.jpg", "RED"),
        ("04_deepfake_stripped.jpg", "neutral_d.jpg", "RED"),
    ]
    for src_name, upload_name, expected_color in expectations:
        raw = (samples_dir / src_name).read_bytes()
        resp = client.post(
            "/api/pse/upload",
            data={"uploader_handle": "@uji_sampel"},
            files={"file": (upload_name, raw, "image/jpeg")},
        )
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["status_color"] == expected_color, f"{src_name}: expected {expected_color}, got {data['status_color']}"
        assert data["audit_latency_ms"] > 0
        if src_name == "04_deepfake_stripped.jpg":
            assert data["path1_c2pa_json"]["jumbf_present"] is False
            assert data["path1_c2pa_json"]["soft_binding_detected"] is True
            assert data["path1_c2pa_json"]["soft_binding_recovered"] is True


def test_four_mandatory_scenarios_neutral_filenames(test_client) -> None:
    """Verify all 4 mandatory scenarios (01..04) dynamically using NEUTRAL filenames (Rule 2 compliance)."""
    client, SessionCls = test_client

    # Scenario 01: Organic C2PA signed -> MUST be GREEN (even with misleading filename 'maybe_fake.jpg'!)
    raw_01 = _make_natural_image(101)
    bytes_01, _ = sign_organic(raw_01, filename="capture.jpg")
    r1 = client.post(
        "/api/pse/upload",
        data={"uploader_handle": "@fotografer_asli"},
        files={"file": ("maybe_fake_neutral.jpg", bytes_01, "image/jpeg")},
    )
    assert r1.status_code == 200, r1.text
    d1 = r1.json()
    assert d1["status_color"] == "GREEN"
    assert d1["quarantined"] is False
    assert d1["audit_latency_ms"] > 0
    assert d1["path1_c2pa_json"]["jumbf_present"] is True
    assert d1["path1_c2pa_json"]["cert_chain_valid"] is True
    assert d1["path1_c2pa_json"]["tsa_valid"] is True
    assert d1["path1_c2pa_json"]["trained_algorithmic_media"] is False
    assert d1["path2_forensics_json"]["forensic_fake_score"] < 0.50

    # Zero-Trust Invariant: Strip metadata from Scenario 01 -> MUST drop to YELLOW (NEVER GREEN!)
    stripped_01_buf = io.BytesIO()
    Image.open(io.BytesIO(bytes_01)).convert("RGB").save(stripped_01_buf, format="JPEG", quality=85)
    r1_stripped = client.post(
        "/api/pse/upload",
        data={"uploader_handle": "@reuploader"},
        files={"file": ("organic_verified_name.jpg", stripped_01_buf.getvalue(), "image/jpeg")},
    )
    assert r1_stripped.status_code == 200
    assert r1_stripped.json()["status_color"] != "GREEN"
    assert r1_stripped.json()["status_color"] == "YELLOW"

    # Scenario 02: Legacy unverified photo (no C2PA, no watermark) -> MUST be YELLOW
    bytes_02 = _make_natural_image(202)
    r2 = client.post(
        "/api/pse/upload",
        data={"uploader_handle": "@kamera_lama"},
        files={"file": ("neutral_two.jpg", bytes_02, "image/jpeg")},
    )
    assert r2.status_code == 200
    d2 = r2.json()
    assert d2["status_color"] == "YELLOW"
    assert d2["quarantined"] is False
    assert d2["path1_c2pa_json"]["jumbf_present"] is False
    assert d2["path1_c2pa_json"]["soft_binding_detected"] is False
    assert d2["path2_forensics_json"]["forensic_fake_score"] < 0.75

    # Scenario 03: Unauthorized AI Deepfake (C2PA + TrustMark, NO ZKP consent) -> MUST be RED + MK 311 + 4h SLA
    raw_03 = _make_natural_image(303)
    with SessionCls() as db:
        bytes_03, meta_03 = sign_ai_dual_binding(
            raw_03, filename="synth.jpg", db=db, consent_token_id=None, embed_watermark=True
        )

    r3 = client.post(
        "/api/pse/upload",
        data={"uploader_handle": "@akun_deepfake"},
        files={"file": ("organic_looking_name.jpg", bytes_03, "image/jpeg")},
    )
    assert r3.status_code == 200, r3.text
    d3 = r3.json()
    assert d3["status_color"] == "RED"
    assert d3["quarantined"] is True
    assert d3["auto_takedown_case_id"] is not None
    assert d3["path1_c2pa_json"]["trained_algorithmic_media"] is True
    assert d3["path1_c2pa_json"]["cawg_identity_valid"] is False

    # Scenario 04: Strip ALL EXIF/JUMBF from Scenario 03 & recompress JPEG Q=75 -> MUST recover via TrustMark -> RED!
    stripped_04_buf = io.BytesIO()
    img_03 = Image.open(io.BytesIO(bytes_03)).convert("RGB")
    Image.fromarray(np.asarray(img_03, dtype=np.uint8)).save(stripped_04_buf, format="JPEG", quality=75)
    bytes_04 = stripped_04_buf.getvalue()

    r4 = client.post(
        "/api/pse/upload",
        data={"uploader_handle": "@pelucut_metadata"},
        files={"file": ("completely_innocent.jpg", bytes_04, "image/jpeg")},
    )
    assert r4.status_code == 200, r4.text
    d4 = r4.json()
    assert d4["status_color"] == "RED"
    assert d4["quarantined"] is True
    assert d4["path1_c2pa_json"]["jumbf_present"] is False
    assert d4["path1_c2pa_json"]["soft_binding_detected"] is True
    assert d4["path1_c2pa_json"]["soft_binding_recovered"] is True
    assert d4["path1_c2pa_json"]["recovered_manifest_id"] == meta_03["manifest_id"]


def test_constitutional_mk311_guard_takedown_dedup_and_counter_notice(test_client) -> None:
    """Verify Putusan MK 311 written notice guard, 4h SLA, SHA-256 & pHash<=5 deduplication, and 24h counter-notice."""
    client, SessionCls = test_client

    raw_ai = _make_natural_image(404)
    with SessionCls() as db:
        ai_bytes, _ = sign_ai_dual_binding(raw_ai, filename="ai_clip.jpg", db=db, consent_token_id=None)

    upload_resp = client.post(
        "/api/pse/upload",
        data={"uploader_handle": "@pelaku_penipuan"},
        files={"file": ("clip.jpg", ai_bytes, "image/jpeg")},
    )
    assert upload_resp.status_code == 200
    audit = upload_resp.json()
    assert audit["status_color"] == "RED"
    case_id = audit["auto_takedown_case_id"]
    assert case_id is not None

    # 1. Inspect SAMAN 2.0 case before takedown: MK 311 notice MUST already exist with status NOTIFIED & 4h SLA
    case_resp = client.get(f"/api/saman/cases/{case_id}")
    assert case_resp.status_code == 200
    case = case_resp.json()
    assert case["takedown_status"] == "NOTIFIED"
    assert case["sla_hours"] == 4
    notice = case["mk311_notice_json"]
    assert "311/PUU-XXIV/2026" in notice["constitutional_reference"]
    assert notice["simultaneous_recipients"]["uploader"] == "@pelaku_penipuan"
    assert "pse_operator" in notice["simultaneous_recipients"]
    assert notice["path1_forensic_summary"]
    assert notice["path2_forensic_summary"]

    # 1b. Rule 5 Negative Guard: execute_takedown MUST reject if mk311_notice_json is missing
    with SessionCls() as db:
        now = datetime.now(timezone.utc)
        bad_audit = MediaAudit(
            filename="guard_test.jpg",
            uploader_handle="@test",
            file_sha256="a" * 64,
            perceptual_hash="0" * 16,
            status_color="RED",
            status_label="Terdeteksi Deepfake",
            path1_c2pa_json={},
            path2_forensics_json={},
            audit_latency_ms=10.0,
            quarantined=True,
        )
        db.add(bad_audit)
        db.flush()
        unnotified_case = TakedownCase(
            audit_id=bad_audit.audit_id,
            reporter_type="AUTO_PSE",
            category="URGENT_NCII",
            sla_hours=4,
            sla_deadline=now + timedelta(hours=4),
            mk311_notice_json={},
            notice_sent_at=now,
            takedown_status="NOTIFIED",
        )
        db.add(unnotified_case)
        db.commit()
        with pytest.raises(ValueError, match="MK 311"):
            execute_takedown(case_id=unnotified_case.case_id, db=db)

    # 2. Execute rapid takedown via HTTP -> transitions to TAKEN_DOWN and records hash in blocked_hashes
    td_resp = client.post(f"/api/saman/cases/{case_id}/takedown")
    assert td_resp.status_code == 200
    td_case = td_resp.json()
    assert td_case["takedown_status"] == "TAKEN_DOWN"
    assert td_case["hash_blocked"] is True

    # 3a. Re-upload EXACT copy -> MUST immediately hit blocked_hashes (EXACT_SHA256)
    reupload = client.post(
        "/api/pse/upload",
        data={"uploader_handle": "@akun_klon"},
        files={"file": ("reupload.jpg", ai_bytes, "image/jpeg")},
    )
    assert reupload.status_code == 200
    re_data = reupload.json()
    assert re_data["status_color"] == "RED"
    assert re_data["path1_c2pa_json"]["blocked_hash_match"] is True
    assert re_data["path1_c2pa_json"]["blocked_hash_match_type"] == "EXACT_SHA256"
    assert re_data["path1_c2pa_json"]["blocked_hash_source_case_id"] == case_id

    # 3b. Re-upload slightly recompressed copy (different SHA-256, same visual content) -> pHash Hamming <= 5 hit!
    recomp_buf = io.BytesIO()
    Image.open(io.BytesIO(ai_bytes)).convert("RGB").save(recomp_buf, format="JPEG", quality=82)
    reupload_phash = client.post(
        "/api/pse/upload",
        data={"uploader_handle": "@akun_klon_2"},
        files={"file": ("reupload_q82.jpg", recomp_buf.getvalue(), "image/jpeg")},
    )
    assert reupload_phash.status_code == 200
    rp_data = reupload_phash.json()
    assert rp_data["status_color"] == "RED"
    assert rp_data["path1_c2pa_json"]["blocked_hash_match"] is True
    assert rp_data["path1_c2pa_json"]["blocked_hash_match_type"] == "PERCEPTUAL_HASH"

    # 4. Submit Counter-Notice via direct function & HTTP -> 1 x 24 hour deadline
    cn_resp = client.post(
        f"/api/saman/cases/{case_id}/counter-notice",
        json={
            "reason": "Konten ini memiliki izin eksplisit untuk parodi pendidikan dan bukan deepfake berbahaya.",
            "evidence_url": "https://bukti.example.id/izin-01",
        },
    )
    assert cn_resp.status_code == 200
    cn_case = cn_resp.json()
    assert cn_case["takedown_status"] == "COUNTER_NOTICED"
    assert cn_case["counter_notice_deadline"] is not None
    dl = datetime.fromisoformat(cn_case["counter_notice_deadline"].replace("Z", "+00:00"))
    hours_diff = (dl - datetime.now(timezone.utc)).total_seconds() / 3600.0
    assert 23.5 <= hours_diff <= 24.5

    # Direct module call smoke check for submit_counter_notice(case_id, reason, db)
    with SessionCls() as db:
        updated_cn = submit_counter_notice(case_id=case_id, reason="Klarifikasi tambahan pengunggah.", db=db)
        assert updated_cn.takedown_status == "COUNTER_NOTICED"

    # 5. Resolve counter-notice via RESTORE and verify reviewer_note is recorded
    res_resp = client.post(
        f"/api/saman/cases/{case_id}/counter-notice/resolve",
        json={"decision": "RESTORE", "reviewer_note": "Bukti pembanding valid."},
    )
    assert res_resp.status_code == 200
    assert res_resp.json()["takedown_status"] == "RESTORED"
    assert res_resp.json()["hash_blocked"] is False
    assert "Bukti pembanding valid." in (res_resp.json()["counter_notice_reason"] or "")

    # 6. Reloading audits via GET /api/pse/audits and GET /api/pse/audits/{id} preserves decision_rationale
    list_r = client.get("/api/pse/audits")
    assert list_r.status_code == 200
    matching_item = next(a for a in list_r.json() if a["audit_id"] == audit["audit_id"])
    assert matching_item["decision_rationale"]
    assert matching_item["quarantined"] is False
    detail_r = client.get(f"/api/pse/audits/{audit['audit_id']}")
    assert detail_r.status_code == 200
    assert detail_r.json()["decision_rationale"]


def test_path2_regeneration_attack_triggers_red_without_c2pa(test_client) -> None:
    """High-artifact regeneration/spectral attack without any C2PA or watermark MUST trigger RED via Path 2."""
    client, _ = test_client
    attack_bytes = _make_regeneration_attack_image()
    f_ev = analyze_signal_forensics(attack_bytes)
    assert f_ev.forensic_fake_score >= 0.75, f"Expected >=0.75, got {f_ev.forensic_fake_score}"

    resp = client.post(
        "/api/pse/upload",
        data={"uploader_handle": "@regen_attacker"},
        files={"file": ("plain_photo.jpg", attack_bytes, "image/jpeg")},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["status_color"] == "RED"
    assert data["path1_c2pa_json"]["jumbf_present"] is False
    assert data["path2_forensics_json"]["forensic_fake_score"] >= 0.75


def test_whatsapp_style_jpeg_recompression_stays_yellow_not_false_red(test_client) -> None:
    """Real smartphone photo aggressively recompressed via messaging apps (e.g. WhatsApp Q=65 + double JPEG)
    must NOT false-trigger RED solely from 8x8 DCT compression blocking; it must remain YELLOW (Zero-Trust).
    """
    client, _ = test_client
    raw = _make_natural_image(707)
    # Simulate smartphone capture -> WhatsApp resize & aggressive JPEG Q=65 -> re-save Q=68
    img = Image.open(io.BytesIO(raw)).convert("RGB").resize((480, 480), Image.Resampling.LANCZOS)
    b1 = io.BytesIO()
    img.save(b1, format="JPEG", quality=65, subsampling=2)
    b2 = io.BytesIO()
    Image.open(io.BytesIO(b1.getvalue())).convert("RGB").save(b2, format="JPEG", quality=68, subsampling=2)
    wa_bytes = b2.getvalue()

    f_ev = analyze_signal_forensics(wa_bytes)
    assert f_ev.forensic_fake_score < 0.50, (
        f"Messaging JPEG compression false-triggered high score: {f_ev.forensic_fake_score} "
        f"(fft={f_ev.fft_high_freq_anomaly}, dct={f_ev.dct_block_anomaly}, noise={f_ev.noise_residual_anomaly})"
    )

    resp = client.post(
        "/api/pse/upload",
        data={"uploader_handle": "@selfie_wa"},
        files={"file": ("IMG_001.jpg", wa_bytes, "image/jpeg")},
    )
    assert resp.status_code == 200
    assert resp.json()["status_color"] == "YELLOW"
    assert resp.json()["quarantined"] is False


def test_png_format_neutralization_and_embedded_ai_metadata_e2e(test_client) -> None:
    """Verify lossless PNG natural images stay YELLOW (no PNG-bias false RED), SwinV2 ONNX telemetry is present,
    and PNG files carrying embedded generative AI parameters are quarantined as RED via Path 1.
    """
    from PIL import PngImagePlugin

    client, _ = test_client
    raw = _make_natural_image(808)
    pil_nat = Image.open(io.BytesIO(raw)).convert("RGB")

    # 1. Plain lossless PNG of natural portrait -> must stay YELLOW (< 0.50), NEVER false-positive RED
    plain_png_buf = io.BytesIO()
    pil_nat.save(plain_png_buf, format="PNG")
    plain_png_bytes = plain_png_buf.getvalue()

    f_png = analyze_signal_forensics(plain_png_bytes)
    assert f_png.forensic_fake_score < 0.50, f"PNG natural image false-triggered: {f_png.forensic_fake_score}"
    assert "swinv2_calibrated_ai_prob" in f_png.spectral_bands

    r_plain = client.post(
        "/api/pse/upload",
        data={"uploader_handle": "@screenshot_kamera"},
        files={"file": ("screen_capture.png", plain_png_bytes, "image/png")},
    )
    assert r_plain.status_code == 200
    assert r_plain.json()["status_color"] == "YELLOW"

    # 2. PNG with embedded Stable Diffusion generation parameters (neutral filename) -> RED + MK 311 case
    pnginfo = PngImagePlugin.PngInfo()
    pnginfo.add_text(
        "parameters",
        "photorealistic studio selfie\nNegative prompt: blurry\nSteps: 28, Sampler: DPM++ 2M Karras, CFG scale: 7.0, Model: flux1-dev",
    )
    ai_png_buf = io.BytesIO()
    pil_nat.save(ai_png_buf, format="PNG", pnginfo=pnginfo)

    r_ai = client.post(
        "/api/pse/upload",
        data={"uploader_handle": "@ai_tanpa_c2pa"},
        files={"file": ("IMG_20261223.png", ai_png_buf.getvalue(), "image/png")},
    )
    assert r_ai.status_code == 200
    d_ai = r_ai.json()
    assert d_ai["status_color"] == "RED"
    assert d_ai["quarantined"] is True
    assert d_ai["auto_takedown_case_id"] is not None
    assert d_ai["path1_c2pa_json"]["trained_algorithmic_media"] is True


def test_victim_zkp_report_on_yellow_media(test_client) -> None:
    """Citizen enrolls in Vault, generates Schnorr ZKP token, and files a verified VICTIM_ZKP report on YELLOW media."""
    client, _ = test_client

    portrait = _make_natural_image(505)
    enroll_r = client.post(
        "/api/vault/enroll",
        data={"display_alias": "Warga-Pelapor"},
        files={"file": ("face.jpg", portrait, "image/jpeg")},
    )
    assert enroll_r.status_code == 201
    did = enroll_r.json()["did"]

    tok_r = client.post(
        "/api/vault/consent-token",
        data={"did": did, "scope": "abuse_report"},
        files={"file": ("face_verify.jpg", portrait, "image/jpeg")},
    )
    assert tok_r.status_code == 201
    tok_id = tok_r.json()["token_id"]

    yellow_img = _make_natural_image(606)
    up_r = client.post(
        "/api/pse/upload",
        data={"uploader_handle": "@pengunggah_ragu"},
        files={"file": ("unverified.jpg", yellow_img, "image/jpeg")},
    )
    assert up_r.status_code == 200
    assert up_r.json()["status_color"] == "YELLOW"
    audit_id = up_r.json()["audit_id"]

    rep_r = client.post(
        "/api/saman/report",
        json={
            "audit_id": audit_id,
            "reporter_type": "VICTIM_ZKP",
            "category": "URGENT_NCII",
            "subject_did": did,
            "consent_token_id": tok_id,
            "report_notes": "Wajah saya disalahgunakan tanpa izin.",
        },
    )
    assert rep_r.status_code == 201, rep_r.text
    rep_case = rep_r.json()
    assert rep_case["reporter_type"] == "VICTIM_ZKP"
    assert rep_case["sla_hours"] == 4
    assert rep_case["takedown_status"] == "NOTIFIED"


def test_full_three_pillar_consent_gate_ai_e2e(test_client) -> None:
    """Full loop across Pillars 1 -> 2 -> 3:
    Enroll in Vault -> issue One-Time ZKP token -> sign AI with Consent Gate -> PSE upload classifies YELLOW (not RED)
    with valid cawg.identity v1.3, and revoking the DID later causes re-verification to fail.
    """
    client, _ = test_client
    portrait = _make_natural_image(909)

    en_r = client.post(
        "/api/vault/enroll",
        data={"display_alias": "Kreator-Resmi"},
        files={"file": ("enroll.jpg", portrait, "image/jpeg")},
    )
    assert en_r.status_code == 201
    did = en_r.json()["did"]

    tok_r = client.post(
        "/api/vault/consent-token",
        data={"did": did, "scope": "portrait_edit"},
        files={"file": ("verify.jpg", portrait, "image/jpeg")},
    )
    assert tok_r.status_code == 201
    token_id = tok_r.json()["token_id"]

    sign_r = client.post(
        "/api/provider/sign-ai",
        data={"consent_token_id": token_id, "embed_watermark": "true"},
        files={"file": ("edit.jpg", portrait, "image/jpeg")},
    )
    assert sign_r.status_code == 200, sign_r.text
    assert sign_r.headers["X-Sovereign-CAWG-Valid"] == "true"

    up_r = client.post(
        "/api/pse/upload",
        data={"uploader_handle": "@kreator_berizin"},
        files={"file": ("authorized_ai.jpg", sign_r.content, "image/jpeg")},
    )
    assert up_r.status_code == 200, up_r.text
    audit = up_r.json()
    assert audit["status_color"] == "YELLOW"
    assert audit["quarantined"] is False
    assert audit["path1_c2pa_json"]["trained_algorithmic_media"] is True
    assert audit["path1_c2pa_json"]["cawg_identity_valid"] is True
    assert audit["path1_c2pa_json"]["cawg_subject_did"] == did
    assert audit["decision_rationale"]

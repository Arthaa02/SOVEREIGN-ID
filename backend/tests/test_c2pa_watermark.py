"""Automated pytest suite for Fase 2: C2PA Hard Binding, TrustMark Soft Binding, cawg.identity & Resolution API."""
from __future__ import annotations

import io
from datetime import datetime, timedelta, timezone
from pathlib import Path

import c2pa
import numpy as np
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from fastapi.testclient import TestClient
from PIL import Image
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker

from app.db.database import Base, get_db
from app.db.models import ConsentToken, SoftBindingRegistry, VaultIdentity
from app.main import create_app
from app.modules.c2pa_service import (
    resolve_soft_binding,
    sign_ai_dual_binding,
    sign_organic,
    verify_manifest_or_recover,
)
from app.modules.vault_zkp import fuzzy_extractor_gen, fuzzy_extractor_rep_and_prove
from app.modules.watermark import (
    AudioSealAdapter,
    VideoSealAdapter,
    compute_media_hashes,
    embed_trustmark,
    extract_trustmark,
    get_watermark_adapter,
)


@pytest.fixture()
def db_session() -> Session:
    eng = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(eng)
    SessionCls = sessionmaker(bind=eng)
    session = SessionCls()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture()
def http_client(tmp_path: Path):
    db_path = tmp_path / "test_fase2_provider.db"
    eng = create_engine(f"sqlite:///{db_path.as_posix()}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(eng)
    SessionCls = sessionmaker(autocommit=False, autoflush=False, bind=eng, expire_on_commit=False)

    app = create_app()

    def _override_db():
        db = SessionCls()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_db
    with TestClient(app) as client:
        yield client, SessionCls


def _make_textured_photo_bytes(seed: int = 123) -> bytes:
    """Generate a natural-looking textured 384x384 RGB JPEG for watermarking & C2PA tests."""
    rng = np.random.default_rng(seed)
    y, x = np.mgrid[0:384, 0:384]
    r = (115 + 55 * np.sin(x / 48.0) * np.cos(y / 62.0) + rng.normal(0, 8, (384, 384))).clip(0, 255)
    g = (125 + 45 * np.cos(x / 55.0 + y / 70.0) + rng.normal(0, 8, (384, 384))).clip(0, 255)
    b = (135 + 40 * np.sin((x + y) / 80.0) + rng.normal(0, 8, (384, 384))).clip(0, 255)
    rgb = np.stack([r, g, b], axis=-1).astype(np.uint8)
    buf = io.BytesIO()
    Image.fromarray(rgb).save(buf, format="JPEG", quality=93)
    return buf.getvalue()


def test_watermark_embed_extract_hashes_and_q75_survival() -> None:
    """TrustMark BCH watermark embeds/extracts cleanly, computes SHA-256 & pHash, and survives JPEG Q=75 stripping."""
    raw = _make_textured_photo_bytes(7)
    raw_sha, raw_phash = compute_media_hashes(raw)
    assert len(raw_sha) == 64
    assert len(raw_phash) >= 16

    emb = embed_trustmark(raw, output_format="JPEG")
    assert emb.alg == "com.adobe.trustmark.Q"
    assert emb.hint_alg == "trustmark-bch-100bit"
    assert len(emb.file_sha256) == 64
    assert len(emb.perceptual_hash) >= 16

    # Strip all metadata and recompress JPEG Q=75
    stripped_buf = io.BytesIO()
    Image.open(io.BytesIO(emb.watermarked_bytes)).convert("RGB").save(stripped_buf, format="JPEG", quality=75)
    ext = extract_trustmark(stripped_buf.getvalue())
    assert ext.detected is True
    assert ext.watermark_value == emb.watermark_value
    assert len(ext.file_sha256) == 64
    assert len(ext.perceptual_hash) >= 16


def test_organic_c2pa_sign_and_verify_with_optional_cawg(db_session: Session) -> None:
    """`sign_organic` signs with `certs/trusted_camera.crt`, passes Root CA trust anchor, TSA, and optional cawg.identity."""
    raw = _make_textured_photo_bytes(10)
    signed_bytes, meta = sign_organic(raw, filename="camera_capture.jpg")
    assert meta["trained_algorithmic_media"] is False
    assert meta["watermark_embedded"] is False
    assert meta["cawg_identity_attached"] is False

    ev = verify_manifest_or_recover(signed_bytes, db=db_session, filename="unmarked_name.jpg")
    assert ev.jumbf_present is True
    assert ev.jumbf_signature_valid is True
    assert ev.cert_chain_valid is True
    assert ev.signer_role == "TRUSTED_DEVICE"
    assert ev.tsa_valid is True
    assert ev.trained_algorithmic_media is False
    assert ev.soft_binding_detected is False

    # Optional cawg.identity on organic capture
    gen = fuzzy_extractor_gen(raw, display_alias="Fotografer-Asli")
    db_session.add(
        VaultIdentity(
            did=gen.did,
            display_alias="Fotografer-Asli",
            public_key_pem=gen.public_key_pem,
            helper_string_b64=gen.helper_string_b64,
            biometric_commitment=gen.biometric_commitment,
            vc_json=gen.vc_json,
        )
    )
    db_session.commit()

    tok_id, zkp_proof, _errs, exp = fuzzy_extractor_rep_and_prove(
        image_bytes=raw,
        did=gen.did,
        helper_string_b64=gen.helper_string_b64,
        expected_public_key_pem=gen.public_key_pem,
        scope="organic_authorship",
    )
    db_session.add(
        ConsentToken(
            token_id=tok_id,
            subject_did=gen.did,
            scope="organic_authorship",
            zkp_proof_json=zkp_proof,
            expires_at=exp,
            used=False,
        )
    )
    db_session.commit()

    signed_with_cawg, meta2 = sign_organic(raw, filename="camera_cawg.jpg", db=db_session, consent_token_id=tok_id)
    assert meta2["cawg_identity_attached"] is True
    assert meta2["cawg_identity_valid"] is True
    ev2 = verify_manifest_or_recover(signed_with_cawg, db=db_session)
    assert ev2.trained_algorithmic_media is False
    assert ev2.cert_chain_valid is True
    assert ev2.cawg_identity_present is True
    assert ev2.cawg_identity_valid is True
    assert ev2.cawg_subject_did == gen.did


def test_ai_dual_binding_and_metadata_stripping_recovery_q75(db_session: Session) -> None:
    """`sign_ai_dual_binding` embeds C2PA + TrustMark & registers in DB; Q=75 metadata stripping recovers manifest."""
    raw = _make_textured_photo_bytes(22)
    ai_signed, meta = sign_ai_dual_binding(raw, filename="synth_portrait.jpg", db=db_session, consent_token_id=None)
    assert meta["trained_algorithmic_media"] is True
    assert meta["watermark_embedded"] is True
    assert meta["cawg_identity_valid"] is False
    assert meta["watermark_alg"] == "com.adobe.trustmark.Q"

    # Confirm persisted in soft_binding_registry
    reg = db_session.execute(
        select(SoftBindingRegistry).where(SoftBindingRegistry.manifest_id == meta["manifest_id"])
    ).scalar_one_or_none()
    assert reg is not None
    assert reg.watermark_value == meta["watermark_value"]

    # 1. Verify intact dual-bound AI image
    ev_intact = verify_manifest_or_recover(ai_signed, db=db_session, filename="neutral_a.jpg")
    assert ev_intact.jumbf_present is True
    assert ev_intact.jumbf_signature_valid is True
    assert ev_intact.cert_chain_valid is True
    assert ev_intact.signer_role == "AI_PROVIDER"
    assert ev_intact.trained_algorithmic_media is True
    assert ev_intact.cawg_identity_valid is False
    assert ev_intact.soft_binding_detected is True

    # 2. Strip ALL EXIF/JUMBF metadata and recompress JPEG Q=75
    img = Image.open(io.BytesIO(ai_signed)).convert("RGB")
    stripped_buf = io.BytesIO()
    img.save(stripped_buf, format="JPEG", quality=75)
    stripped_bytes = stripped_buf.getvalue()

    ev_stripped = verify_manifest_or_recover(stripped_bytes, db=db_session, filename="neutral_b.jpg")
    assert ev_stripped.jumbf_present is False
    assert ev_stripped.soft_binding_detected is True
    assert ev_stripped.soft_binding_recovered is True
    assert ev_stripped.recovered_manifest_id == meta["manifest_id"]
    assert ev_stripped.trained_algorithmic_media is True
    assert ev_stripped.cawg_identity_valid is False

    # 3. Direct Soft-Binding Resolution lookup check
    match = resolve_soft_binding(db=db_session, alg=meta["watermark_alg"], hint_value=meta["watermark_value"])
    assert match.matched is True
    assert match.manifestId == meta["manifest_id"]
    assert match.recoveredManifest is not None
    assert match.recoveredManifest.trainedAlgorithmicMedia is True
    assert match.recoveredManifest.cawg_identity_valid is False


def test_http_endpoints_provider_and_matches_by_content_q75(http_client) -> None:
    """Verify full HTTP workflow: /api/provider/sign-organic, /api/provider/sign-ai, Q=75 strip, /api/matches/byContent & /api/registry/manifests/{id}."""
    client, SessionCls = http_client
    raw = _make_textured_photo_bytes(55)

    # 1. POST /api/provider/sign-organic
    org_resp = client.post(
        "/api/provider/sign-organic",
        files={"file": ("camera.jpg", raw, "image/jpeg")},
    )
    assert org_resp.status_code == 200
    assert org_resp.headers["X-Sovereign-Trained-AI"] == "false"
    with SessionCls() as db:
        ev_org = verify_manifest_or_recover(org_resp.content, db=db)
        assert ev_org.jumbf_present is True
        assert ev_org.jumbf_signature_valid is True
        assert ev_org.cert_chain_valid is True
        assert ev_org.trained_algorithmic_media is False

    # 2. POST /api/provider/sign-ai (without consent token)
    ai_resp = client.post(
        "/api/provider/sign-ai",
        data={"embed_watermark": "true"},
        files={"file": ("gen.jpg", raw, "image/jpeg")},
    )
    assert ai_resp.status_code == 200
    manifest_id = ai_resp.headers["X-Sovereign-Manifest-Id"]
    wm_alg = ai_resp.headers["X-Sovereign-Watermark-Alg"]
    assert ai_resp.headers["X-Sovereign-Trained-AI"] == "true"
    assert ai_resp.headers["X-Sovereign-CAWG-Valid"] == "false"
    assert wm_alg == "com.adobe.trustmark.Q"

    # 3. Strip ALL metadata (EXIF/JUMBF) and recompress JPEG Q=75
    stripped_buf = io.BytesIO()
    Image.open(io.BytesIO(ai_resp.content)).convert("RGB").save(stripped_buf, format="JPEG", quality=75)
    stripped_bytes = stripped_buf.getvalue()

    # Confirm JUMBF is completely stripped, then extract TrustMark from Q=75 pixels
    ext = extract_trustmark(stripped_bytes)
    assert ext.detected is True
    assert ext.watermark_value is not None

    # 4. Call POST /api/matches/byContent (SPEC Section 4.B exact contract)
    match_resp = client.post(
        "/api/matches/byContent",
        json={
            "alg": ext.alg,
            "hintAlg": ext.hint_alg,
            "hintValue": ext.watermark_value,
        },
    )
    assert match_resp.status_code == 200
    mj = match_resp.json()
    assert mj["matched"] is True
    assert mj["manifestId"] == manifest_id
    assert mj["endpoint"] == f"/api/registry/manifests/{manifest_id}"
    assert mj["recoveredManifest"]["trainedAlgorithmicMedia"] is True
    assert mj["recoveredManifest"]["cawg_identity_valid"] is False
    assert mj["recoveredManifest"]["tsa_timestamp"]

    # 5. Fetch full manifest from GET /api/registry/manifests/{manifest_id}
    reg_resp = client.get(mj["endpoint"])
    assert reg_resp.status_code == 200
    rj = reg_resp.json()
    assert rj["manifestId"] == manifest_id
    assert rj["alg"] == wm_alg
    assert rj["manifest"]["trainedAlgorithmicMedia"] is True


def test_ai_signing_with_valid_zkp_consent_gate_and_one_time_use(db_session: Session) -> None:
    """Consent Gate accepts a valid one-time Schnorr ZKP token, embeds cawg.identity v1.3, and blocks token reuse."""
    raw = _make_textured_photo_bytes(33)
    gen = fuzzy_extractor_gen(raw, display_alias="Warga-Consent")
    ident = VaultIdentity(
        did=gen.did,
        display_alias="Warga-Consent",
        public_key_pem=gen.public_key_pem,
        helper_string_b64=gen.helper_string_b64,
        biometric_commitment=gen.biometric_commitment,
        vc_json=gen.vc_json,
    )
    db_session.add(ident)
    db_session.commit()

    tok_id, zkp_proof, _errs, exp = fuzzy_extractor_rep_and_prove(
        image_bytes=raw,
        did=gen.did,
        helper_string_b64=gen.helper_string_b64,
        expected_public_key_pem=gen.public_key_pem,
        scope="portrait_edit",
    )
    tok_row = ConsentToken(
        token_id=tok_id,
        subject_did=gen.did,
        scope="portrait_edit",
        zkp_proof_json=zkp_proof,
        expires_at=exp,
        used=False,
    )
    db_session.add(tok_row)
    db_session.commit()

    ai_consented, meta = sign_ai_dual_binding(raw, filename="authorized_edit.jpg", db=db_session, consent_token_id=tok_id)
    assert meta["cawg_identity_attached"] is True
    assert meta["cawg_identity_valid"] is True

    ev = verify_manifest_or_recover(ai_consented, db=db_session)
    assert ev.cawg_identity_present is True
    assert ev.cawg_identity_valid is True
    assert ev.cawg_subject_did == gen.did

    # Attempting to reuse the same one-time consent token MUST be rejected
    with pytest.raises(ValueError, match="sudah pernah digunakan"):
        sign_ai_dual_binding(raw, filename="replay.jpg", db=db_session, consent_token_id=tok_id)


def test_rogue_untrusted_ca_with_spoofed_cn_is_rejected(db_session: Session) -> None:
    """A forged X.509 chain from an untrusted CA spoofing Trusted Camera CN MUST fail cert_chain_valid."""
    now = datetime.now(timezone.utc)
    rogue_ca_key = ec.generate_private_key(ec.SECP256R1())
    rogue_ca_name = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "ID"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Rogue Untrusted CA"),
            x509.NameAttribute(NameOID.COMMON_NAME, "Rogue Root CA"),
        ]
    )
    rogue_ca_cert = (
        x509.CertificateBuilder()
        .subject_name(rogue_ca_name)
        .issuer_name(rogue_ca_name)
        .public_key(rogue_ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(rogue_ca_key.public_key()), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(rogue_ca_key, hashes.SHA256())
    )

    rogue_key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "ID"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SOVEREIGN-ID LOCAL_PSRE_SIMULATION"),
            x509.NameAttribute(NameOID.COMMON_NAME, "Trusted Organic Camera 01 [LOCAL_PSRE_SIMULATION]"),
        ]
    )
    rogue_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(rogue_ca_name)
        .public_key(rogue_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(rogue_key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(rogue_ca_key.public_key()), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.EMAIL_PROTECTION]), critical=False)
        .sign(rogue_ca_key, hashes.SHA256())
    )
    rogue_chain_pem = rogue_cert.public_bytes(serialization.Encoding.PEM) + rogue_ca_cert.public_bytes(
        serialization.Encoding.PEM
    )
    rogue_key_pem = rogue_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )

    raw = _make_textured_photo_bytes(44)
    si = c2pa.C2paSignerInfo(alg=b"es256", sign_cert=rogue_chain_pem, private_key=rogue_key_pem, ta_url=None)
    signer = c2pa.Signer.from_info(si)
    mdef = {
        "claim_generator": "SpoofedCam/1.0",
        "title": "forged.jpg",
        "format": "image/jpeg",
        "assertions": [
            {
                "label": "c2pa.actions",
                "data": {
                    "actions": [
                        {
                            "action": "c2pa.created",
                            "digitalSourceType": "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture",
                        }
                    ]
                },
            }
        ],
    }
    dst = io.BytesIO()
    c2pa.Builder(mdef).sign(signer, "image/jpeg", io.BytesIO(raw), dst)

    ev = verify_manifest_or_recover(dst.getvalue(), db=db_session)
    assert ev.jumbf_present is True
    assert ev.cert_chain_valid is False


def test_phase2_audio_video_adapter_interfaces() -> None:
    """Verify extensible Phase 2 AudioSeal & VideoSeal adapter interfaces exist."""
    audio = get_watermark_adapter("audio")
    video = get_watermark_adapter("video")
    assert isinstance(audio, AudioSealAdapter)
    assert isinstance(video, VideoSealAdapter)
    with pytest.raises(NotImplementedError):
        audio.embed(b"dummy")
    with pytest.raises(NotImplementedError):
        video.extract(b"dummy")


def test_external_c2pa_composite_ai_and_embedded_png_ai_metadata(db_session: Session) -> None:
    """Verify real-world C2PA `compositeWithTrainedAlgorithmicMedia` (case-insensitive) & embedded PNG AI metadata."""
    from PIL.PngImagePlugin import PngInfo

    # 1. External CA signing `compositeWithTrainedAlgorithmicMedia` (e.g. OpenAI / Generative Fill)
    ext_ca_key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    ca_subj = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "External AI Corp"),
            x509.NameAttribute(NameOID.COMMON_NAME, "External AI Media Root CA"),
        ]
    )
    ext_ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_subj)
        .issuer_name(ca_subj)
        .public_key(ext_ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ext_ca_key.public_key()), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ext_ca_key, hashes.SHA256())
    )
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf_subj = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "External AI Corp"),
            x509.NameAttribute(NameOID.COMMON_NAME, "External Generative AI Service"),
        ]
    )
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_subj)
        .issuer_name(ca_subj)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ext_ca_key.public_key()), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.EMAIL_PROTECTION]), critical=False)
        .sign(ext_ca_key, hashes.SHA256())
    )
    chain_pem = leaf_cert.public_bytes(serialization.Encoding.PEM) + ext_ca_cert.public_bytes(
        serialization.Encoding.PEM
    )
    key_pem = leaf_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )

    raw = _make_textured_photo_bytes(91)
    signer = c2pa.Signer.from_info(
        c2pa.C2paSignerInfo(alg=b"es256", sign_cert=chain_pem, private_key=key_pem, ta_url=None)
    )
    mdef = {
        "claim_generator": "GenerativeFill/2.0",
        "title": "composite_ai.jpg",
        "format": "image/jpeg",
        "assertions": [
            {
                "label": "c2pa.actions",
                "data": {
                    "actions": [
                        {
                            "action": "c2pa.created",
                            "digitalSourceType": "http://cv.iptc.org/newscodes/digitalsourcetype/compositeWithTrainedAlgorithmicMedia",
                        }
                    ]
                },
            }
        ],
    }
    dst = io.BytesIO()
    c2pa.Builder(mdef).sign(signer, "image/jpeg", io.BytesIO(raw), dst)

    ev_ext = verify_manifest_or_recover(dst.getvalue(), db=db_session)
    assert ev_ext.jumbf_present is True
    assert ev_ext.jumbf_signature_valid is True
    assert ev_ext.cert_chain_valid is False
    assert ev_ext.trained_algorithmic_media is True
    assert ev_ext.signer_role == "EXTERNAL_AI_PROVIDER"

    # 2. PNG with embedded Stable Diffusion generation parameters (no C2PA JUMBF)
    pil_img = Image.open(io.BytesIO(raw)).convert("RGB")
    png_meta = PngInfo()
    png_meta.add_text("parameters", "ultra realistic portrait\nSteps: 28, Sampler: DPM++ 2M Karras, CFG scale: 7.0")
    png_buf = io.BytesIO()
    pil_img.save(png_buf, format="PNG", pnginfo=png_meta)

    ev_png = verify_manifest_or_recover(png_buf.getvalue(), db=db_session, filename="innocent_photo.png")
    assert ev_png.jumbf_present is False
    assert ev_png.trained_algorithmic_media is True
    assert ev_png.signer_role == "EMBEDDED_AI_METADATA"


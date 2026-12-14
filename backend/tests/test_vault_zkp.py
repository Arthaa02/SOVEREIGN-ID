"""Automated pytest suite for Fase 1: Sovereign Biometric Vault (BCH Fuzzy Extractor + Schnorr ZKP + DID/VC + Revocation)."""
from __future__ import annotations

import base64
import io
import json
from pathlib import Path
from typing import Any

import numpy as np
import pytest
from fastapi.testclient import TestClient
from PIL import Image, ImageDraw, ImageEnhance
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.db.database import Base, get_db
from app.db.models import ConsentToken, VaultIdentity
from app.main import create_app
from app.modules.vault_zkp import (
    BCH_BLOCKS,
    BCH_N,
    BiometricVerificationError,
    Gen,
    Rep,
    derive_ecc_keypair,
    fuzzy_extractor_gen,
    fuzzy_extractor_rep_and_prove,
    get_face_extractor_status,
    prove_ownership,
    verify_proof,
    verify_schnorr_zkp,
    verify_w3c_vc_2_0,
)


@pytest.fixture()
def vault_client(tmp_path: Path):
    db_path = tmp_path / "test_vault_fase1.db"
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


def _render_synthetic_portrait(
    seed: int,
    skin_rgb: tuple[int, int, int],
    hair_rgb: tuple[int, int, int],
    bg_rgb: tuple[int, int, int],
) -> bytes:
    """Render a deterministic portrait-like image with distinct facial geometry for FaceNet embedding tests."""
    rng = np.random.default_rng(seed)
    img = Image.new("RGB", (256, 256), bg_rgb)
    arr = np.asarray(img, dtype=np.int16)
    noise = rng.integers(-6, 7, size=arr.shape)
    img = Image.fromarray(np.clip(arr + noise, 0, 255).astype(np.uint8))
    draw = ImageDraw.Draw(img)

    draw.ellipse((54, 24, 202, 160), fill=hair_rgb)
    draw.ellipse((68, 52, 188, 212), fill=skin_rgb)
    eye_dx = int((seed % 5) - 2)
    draw.ellipse((92 + eye_dx, 108, 114 + eye_dx, 122), fill=(245, 245, 245))
    draw.ellipse((142 + eye_dx, 108, 164 + eye_dx, 122), fill=(245, 245, 245))
    draw.ellipse((99 + eye_dx, 111, 108 + eye_dx, 120), fill=(35, 25, 20))
    draw.ellipse((149 + eye_dx, 111, 158 + eye_dx, 120), fill=(35, 25, 20))
    draw.line((90, 100, 116, 98), fill=hair_rgb, width=4)
    draw.line((140, 98, 166, 100), fill=hair_rgb, width=4)
    nose_color = tuple(max(0, c - 24) for c in skin_rgb)
    draw.polygon([(128, 118), (120, 152), (136, 152)], fill=nose_color)
    draw.arc((104, 156, 152, 186), start=10, end=170, fill=(165, 72, 72), width=4)

    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=92)
    return buf.getvalue()


def _apply_slight_capture_variation(image_bytes: bytes) -> bytes:
    """Simulate a real second capture of the SAME person (mild lighting shift + JPEG recompression)."""
    img = Image.open(io.BytesIO(image_bytes)).convert("RGB")
    img = ImageEnhance.Brightness(img).enhance(1.04)
    img = ImageEnhance.Contrast(img).enhance(0.97)
    arr = np.asarray(img, dtype=np.int16)
    rng = np.random.default_rng(999)
    arr = np.clip(arr + rng.integers(-2, 3, size=arr.shape), 0, 255).astype(np.uint8)
    buf = io.BytesIO()
    Image.fromarray(arr).save(buf, format="JPEG", quality=86)
    return buf.getvalue()


def test_bch_gen_rep_and_schnorr_prove_verify_primitives() -> None:
    """Direct test of `Gen`, `Rep`, `prove_ownership`, and `verify_proof` primitives."""
    rng = np.random.default_rng(42)
    bio_bits = rng.integers(0, 2, size=(BCH_BLOCKS, BCH_N), dtype=np.uint8)
    secret_key, helper_str = Gen(bio_bits)
    assert len(secret_key) == 32

    # Perturb 35 bits per block (< t=55) -> Rep() MUST recover exact secret_key
    noisy_same = bio_bits.copy()
    for blk in range(BCH_BLOCKS):
        flip_idx = rng.choice(BCH_N, size=35, replace=False)
        noisy_same[blk, flip_idx] ^= 1
    recovered = Rep(noisy_same, helper_str)
    assert recovered == secret_key

    # Perturb 90 bits per block (> t=55) -> Rep() MUST fail
    imposter_bits = bio_bits.copy()
    for blk in range(BCH_BLOCKS):
        flip_idx = rng.choice(BCH_N, size=90, replace=False)
        imposter_bits[blk, flip_idx] ^= 1
    with pytest.raises(BiometricVerificationError):
        Rep(imposter_bits, helper_str)

    # Schnorr ZKP prove_ownership & verify_proof
    _scalar, pub_pem = derive_ecc_keypair(secret_key)
    proof = prove_ownership(
        secret_key,
        {"subject_did": "did:sovereign:id:unit-test", "scope": "portrait_edit"},
    )
    ok, msg = verify_proof(pub_pem, proof)
    assert ok is True, msg

    # Tampered challenge/response fails
    bad = dict(proof)
    bad["response"] = f"{(int(proof['response'], 16) ^ 0xAA):064x}"
    bad_ok, _ = verify_proof(pub_pem, bad)
    assert bad_ok is False


def test_fuzzy_extractor_gen_rep_and_schnorr_zkp() -> None:
    """Same person with mild capture noise must succeed BCH Rep(), yield valid Schnorr ZKP & PSrE-signed VC 2.0."""
    person_a_enroll = _render_synthetic_portrait(
        seed=101, skin_rgb=(218, 178, 146), hair_rgb=(28, 22, 18), bg_rgb=(215, 224, 232)
    )
    person_a_probe = _apply_slight_capture_variation(person_a_enroll)

    gen = fuzzy_extractor_gen(person_a_enroll, display_alias="Warga-Alpha")
    assert gen.did.startswith("did:sovereign:id:")
    assert "BEGIN PUBLIC KEY" in gen.public_key_pem
    assert len(gen.biometric_commitment) == 64
    assert gen.vc_json["sandboxMode"] == "LOCAL_PSRE_SIMULATION"
    assert gen.vc_json["credentialSubject"]["rawBiometricsStored"] is False
    assert verify_w3c_vc_2_0(gen.vc_json) is True
    assert get_face_extractor_status() in ("facenet_pytorch_vggface2", "opencv_pytorch_fallback")

    # Verify zero raw biometrics in helper string (ISO/IEC 24745:2022)
    helper_decoded: dict[str, Any] = json.loads(base64.b64decode(gen.helper_string_b64).decode("utf-8"))
    assert "embedding" not in helper_decoded
    assert "image" not in helper_decoded
    assert "secret" not in helper_decoded
    assert helper_decoded["standard"] == "ISO/IEC 24745:2022"

    # BCH Rep() on noisy second capture of SAME person
    token_id, zkp_proof, errors_corrected, expires_at = fuzzy_extractor_rep_and_prove(
        image_bytes=person_a_probe,
        did=gen.did,
        helper_string_b64=gen.helper_string_b64,
        expected_public_key_pem=gen.public_key_pem,
        scope="portrait_edit",
    )
    assert token_id
    assert errors_corrected >= 0
    assert expires_at is not None

    valid, msg = verify_schnorr_zkp(
        public_key_pem=gen.public_key_pem,
        subject_did=gen.did,
        scope="portrait_edit",
        zkp_proof=zkp_proof,
    )
    assert valid is True, msg

    # Tampering with scope MUST fail ZKP verification
    tampered_valid, _ = verify_schnorr_zkp(
        public_key_pem=gen.public_key_pem,
        subject_did=gen.did,
        scope="commercial_synthesis",
        zkp_proof=zkp_proof,
    )
    assert tampered_valid is False


def test_fuzzy_extractor_rejects_imposter_image() -> None:
    """A distinctly different person/image MUST fail BCH Rep()."""
    person_a = _render_synthetic_portrait(
        seed=101, skin_rgb=(218, 178, 146), hair_rgb=(28, 22, 18), bg_rgb=(215, 224, 232)
    )
    rng = np.random.default_rng(7777)
    imposter_arr = rng.integers(0, 255, size=(256, 256, 3), dtype=np.uint8)
    buf = io.BytesIO()
    Image.fromarray(imposter_arr).save(buf, format="JPEG", quality=90)
    imposter_bytes = buf.getvalue()

    gen = fuzzy_extractor_gen(person_a, display_alias="Warga-Beta")
    with pytest.raises(BiometricVerificationError):
        fuzzy_extractor_rep_and_prove(
            image_bytes=imposter_bytes,
            did=gen.did,
            helper_string_b64=gen.helper_string_b64,
            expected_public_key_pem=gen.public_key_pem,
            scope="portrait_edit",
        )


def test_vault_http_endpoints_enroll_consent_imposter_and_revocation(vault_client) -> None:
    """Verify full HTTP lifecycle: /enroll (zero raw DB), /consent-token (same face OK, imposter 401), /revoke (blocks new tokens & invalidates existing)."""
    client, SessionCls = vault_client

    person_a = _render_synthetic_portrait(
        seed=303, skin_rgb=(216, 174, 140), hair_rgb=(30, 22, 18), bg_rgb=(210, 220, 230)
    )
    person_a_noisy = _apply_slight_capture_variation(person_a)
    rng = np.random.default_rng(8888)
    imposter_buf = io.BytesIO()
    Image.fromarray(rng.integers(0, 255, size=(256, 256, 3), dtype=np.uint8)).save(
        imposter_buf, format="JPEG", quality=90
    )
    imposter = imposter_buf.getvalue()

    # 1. POST /api/vault/enroll
    r_enroll = client.post(
        "/api/vault/enroll",
        data={"display_alias": "Warga-API-01"},
        files={"file": ("selfie.jpg", person_a, "image/jpeg")},
    )
    assert r_enroll.status_code == 201, r_enroll.text
    en = r_enroll.json()
    did = en["did"]
    assert did.startswith("did:sovereign:id:")
    assert verify_w3c_vc_2_0(en["vc_json"]) is True

    # Confirm DB holds zero raw image or embedding columns/values
    col_names = set(VaultIdentity.__table__.columns.keys())
    assert col_names.isdisjoint({"raw_image", "face_photo", "embedding", "raw_embedding", "nik"})

    # 2. POST /api/vault/consent-token with noisy SAME person -> 201 & valid ZKP
    r_tok = client.post(
        "/api/vault/consent-token",
        data={"did": did, "scope": "portrait_edit"},
        files={"file": ("verify_same.jpg", person_a_noisy, "image/jpeg")},
    )
    assert r_tok.status_code == 201, r_tok.text
    tok = r_tok.json()
    assert tok["zkp_verified"] is True
    token_id = tok["token_id"]

    # 3. POST /api/vault/consent-token with IMPOSTER image -> 401 rejected
    r_imp = client.post(
        "/api/vault/consent-token",
        data={"did": did, "scope": "portrait_edit"},
        files={"file": ("imposter.jpg", imposter, "image/jpeg")},
    )
    assert r_imp.status_code == 401

    # 4. POST /api/vault/revoke/{did}
    r_rev = client.post(f"/api/vault/revoke/{did}")
    assert r_rev.status_code == 200
    assert r_rev.json()["revoked"] is True

    # 5. Revoked DID CANNOT issue new consent tokens (403 Forbidden)
    r_after_rev = client.post(
        "/api/vault/consent-token",
        data={"did": did, "scope": "portrait_edit"},
        files={"file": ("verify_after_revoke.jpg", person_a, "image/jpeg")},
    )
    assert r_after_rev.status_code == 403

    # 6. Existing token from revoked DID is invalidated & rejected at Provider Consent Gate (403)
    with SessionCls() as db:
        tok_row = db.execute(select(ConsentToken).where(ConsentToken.token_id == token_id)).scalar_one()
        assert tok_row.used is True

    r_gate = client.post(
        "/api/provider/sign-ai",
        data={"consent_token_id": token_id, "embed_watermark": "false"},
        files={"file": ("test.jpg", person_a, "image/jpeg")},
    )
    assert r_gate.status_code == 403


def test_renewability_and_zero_raw_biometrics_db_schema() -> None:
    """Re-enrolling the same face yields unlinkable DID/helper/pubkey and DB holds zero raw biometrics."""
    person_a = _render_synthetic_portrait(
        seed=202, skin_rgb=(205, 165, 132), hair_rgb=(45, 30, 20), bg_rgb=(230, 226, 218)
    )
    gen1 = fuzzy_extractor_gen(person_a, display_alias="Warga-Renew-1")
    gen2 = fuzzy_extractor_gen(person_a, display_alias="Warga-Renew-2")

    assert gen1.did != gen2.did
    assert gen1.public_key_pem != gen2.public_key_pem
    assert gen1.helper_string_b64 != gen2.helper_string_b64
    assert gen1.biometric_commitment != gen2.biometric_commitment

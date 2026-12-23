"""Pillar 2: C2PA Hard-Binding JUMBF Signing, cawg.identity v1.3, Local TSA & Soft-Binding Recovery.

Implements:
- Real C2PA JUMBF signing using `c2pa-python` (ES256 / P-256) with local OpenSSL X.509 chains
  (`LOCAL_PSRE_SIMULATION` for PSrE Induk BSSN Root CA + Device / AI Provider certificates)
- Real cryptographic timestamp signing (`LOCAL_TSA_SIMULATION`) verified against local Root CA
- Real `cawg.identity` v1.3 assertion embedding and Schnorr ZKP verification
- Real C2PA JUMBF verification with `c2pa.Reader` + trust anchor validation (`root_ca.pem`)
- Real Soft-Binding Resolution (`POST /api/matches/byContent`) against `soft_binding_registry`
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import c2pa
import imagehash
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from PIL import Image
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db.database import is_valid_uuid
from app.db.models import ConsentToken, SoftBindingRegistry, VaultIdentity
from app.modules.vault_zkp import verify_schnorr_zkp
from app.modules.watermark import compute_media_hashes, get_watermark_adapter
from app.schemas.contracts import (
    CawgIdentityAssertion,
    CawgIdentityData,
    CawgReferencedAssertion,
    CawgSignerPayload,
    Path1C2paEvidence,
    RecoveredManifestSummary,
    SoftBindingMatchResponse,
    ZkpProofPayload,
)

IPTC_DIGITAL_CAPTURE = "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture"
IPTC_TRAINED_ALGORITHMIC = "http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia"

_c2pa_settings_lock = threading.Lock()
_c2pa_trust_loaded = False


def compute_hashes(image_bytes: bytes) -> tuple[str, str]:
    """Compute cryptographic SHA-256 and perceptual hash (pHash) via watermark module."""
    return compute_media_hashes(image_bytes)


def detect_mime_type(image_bytes: bytes, filename: str = "") -> str:
    """Detect image MIME type from magic bytes with filename fallback."""
    if image_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if image_bytes.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if len(image_bytes) >= 12 and image_bytes[:4] == b"RIFF" and image_bytes[8:12] == b"WEBP":
        return "image/webp"
    lower = filename.lower()
    if lower.endswith(".png"):
        return "image/png"
    if lower.endswith(".webp"):
        return "image/webp"
    return "image/jpeg"


def _build_c2pa_context() -> c2pa.Context:
    """Create a per-operation C2PA Context trusting our local PSrE Sandbox Root CA (`certs/root_ca.pem`)."""
    settings = get_settings()
    root_ca_pem = settings.resolve_path(settings.root_ca_cert).read_text(encoding="utf-8")
    c2pa_cfg = {
        "trust": {
            "trust_anchors": root_ca_pem,
        },
        "verify": {
            "verify_after_reading": True,
            "verify_after_sign": True,
            "verify_trust": True,
        },
    }
    return c2pa.Context.from_dict(c2pa_cfg)


def _load_cert_info(cert_path: Path) -> tuple[x509.Certificate, str, str, str]:
    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    cn_attrs = cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
    ou_attrs = cert.subject.get_attributes_for_oid(x509.oid.NameOID.ORGANIZATIONAL_UNIT_NAME)
    cn = str(cn_attrs[0].value) if cn_attrs else ""
    ou = str(ou_attrs[0].value) if ou_attrs else ""
    serial_hex = format(cert.serial_number, "x").lower()
    return cert, cn, ou, serial_hex


def _verify_cert_signed_by_root(leaf_cert: x509.Certificate, root_cert: x509.Certificate) -> bool:
    """Cryptographically verify leaf X.509 certificate signature and validity against local Root CA."""
    now = datetime.now(timezone.utc)
    if not (leaf_cert.not_valid_before_utc <= now <= leaf_cert.not_valid_after_utc):
        return False
    if not (root_cert.not_valid_before_utc <= now <= root_cert.not_valid_after_utc):
        return False
    try:
        root_pub = root_cert.public_key()
        assert isinstance(root_pub, ec.EllipticCurvePublicKey)
        root_pub.verify(
            leaf_cert.signature,
            leaf_cert.tbs_certificate_bytes,
            ec.ECDSA(leaf_cert.signature_hash_algorithm),  # type: ignore[arg-type]
        )
        return True
    except Exception:
        return False


def create_local_tsa_token(manifest_id: str, content_sha256: str) -> dict[str, Any]:
    """Generate a cryptographically signed RFC 3161 TSA simulation token (LOCAL_TSA_SIMULATION)."""
    settings = get_settings()
    ts_iso = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    payload = {
        "manifest_id": manifest_id,
        "content_sha256": content_sha256,
        "timestamp": ts_iso,
        "tsa_mode": settings.tsa_mode,
        "authority": "Sovereign Local TSA [LOCAL_TSA_SIMULATION]",
    }
    canonical = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    tsa_key = serialization.load_pem_private_key(
        settings.resolve_path(settings.tsa_key).read_bytes(), password=None
    )
    assert isinstance(tsa_key, ec.EllipticCurvePrivateKey)
    sig = tsa_key.sign(canonical, ec.ECDSA(hashes.SHA256()))
    return {
        **payload,
        "signature_alg": "ECDSA-P256-SHA256",
        "signature_b64": base64.b64encode(sig).decode("ascii"),
    }


def verify_local_tsa_token(tsa_data: dict[str, Any]) -> tuple[bool, str | None]:
    """Verify the local TSA token signature and certificate chain to local Root CA."""
    settings = get_settings()
    try:
        tsa_cert = x509.load_pem_x509_certificate(settings.resolve_path(settings.tsa_cert).read_bytes())
        root_cert = x509.load_pem_x509_certificate(settings.resolve_path(settings.root_ca_cert).read_bytes())
        if not _verify_cert_signed_by_root(tsa_cert, root_cert):
            return False, None

        sig = base64.b64decode(tsa_data["signature_b64"])
        payload = {
            "manifest_id": tsa_data["manifest_id"],
            "content_sha256": tsa_data["content_sha256"],
            "timestamp": tsa_data["timestamp"],
            "tsa_mode": tsa_data["tsa_mode"],
            "authority": tsa_data["authority"],
        }
        canonical = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        tsa_pub = tsa_cert.public_key()
        assert isinstance(tsa_pub, ec.EllipticCurvePublicKey)
        tsa_pub.verify(sig, canonical, ec.ECDSA(hashes.SHA256()))
        return True, str(tsa_data["timestamp"])
    except Exception:
        return False, None


def build_cawg_identity_assertion(
    subject_did: str,
    zkp_proof_json: dict[str, Any],
) -> dict[str, Any]:
    """Construct the exact `cawg.identity` v1.3 assertion structure (SPEC Section 4.A)."""
    assertion = CawgIdentityAssertion(
        label="cawg.identity",
        data=CawgIdentityData(
            signer_payload=CawgSignerPayload(
                referenced_assertions=[
                    CawgReferencedAssertion(url="self#jumbf=c2pa.assertions/c2pa.hash.data"),
                    CawgReferencedAssertion(url="self#jumbf=c2pa.assertions/c2pa.actions"),
                ],
                sig_type="cawg.x509.cose",
                role="biometric_subject_consent",
            ),
            credential_type="application/vc",
            subject_did=subject_did,
            zkp_consent_proof=ZkpProofPayload(
                protocol=str(zkp_proof_json["protocol"]),
                commitment=str(zkp_proof_json["commitment"]),
                challenge=str(zkp_proof_json["challenge"]),
                response=str(zkp_proof_json["response"]),
                token_id=str(zkp_proof_json["token_id"]),
                expires_at=str(zkp_proof_json["expires_at"]),
            ),
        ),
    )
    return assertion.model_dump()


def _sign_c2pa_bytes(
    image_bytes: bytes,
    mime_type: str,
    manifest_def: dict[str, Any],
    chain_path: Path,
    key_path: Path,
) -> bytes:
    """Embed a real C2PA JUMBF manifest into JPEG/PNG bytes via c2pa-python."""
    ctx = _build_c2pa_context()
    cert_chain = chain_path.read_bytes()
    priv_key = key_path.read_bytes()
    signer_info = c2pa.C2paSignerInfo(
        alg=b"es256",
        sign_cert=cert_chain,
        private_key=priv_key,
        ta_url=None,
    )
    signer = c2pa.Signer.from_info(signer_info)
    builder = c2pa.Builder(manifest_def, context=ctx)
    src_buf = io.BytesIO(image_bytes)
    dst_buf = io.BytesIO()
    builder.sign(signer, mime_type, src_buf, dst_buf)
    return dst_buf.getvalue()


def _validate_and_consume_consent_token(
    consent_token_id: str,
    db: Session,
) -> tuple[dict[str, Any], str]:
    """Validate a one-time ZKP consent token in `consent_tokens`, verify Schnorr ZKP, and mark as used."""
    if not is_valid_uuid(consent_token_id):
        raise ValueError(f"Consent token tidak valid atau tidak ditemukan: {consent_token_id}")
    tok_row = db.execute(
        select(ConsentToken).where(ConsentToken.token_id == consent_token_id)
    ).scalar_one_or_none()
    if tok_row is None:
        raise ValueError(f"Consent token tidak ditemukan: {consent_token_id}")
    if tok_row.used:
        raise ValueError("Consent token satu kali sudah pernah digunakan.")

    ident_row = db.execute(
        select(VaultIdentity).where(VaultIdentity.did == tok_row.subject_did)
    ).scalar_one_or_none()
    if ident_row is None or ident_row.revoked:
        raise ValueError("Identitas DID subjek tidak aktif atau telah dicabut.")

    zkp_ok, zkp_msg = verify_schnorr_zkp(
        public_key_pem=ident_row.public_key_pem,
        subject_did=ident_row.did,
        scope=tok_row.scope,
        zkp_proof=tok_row.zkp_proof_json,
        check_expiry=True,
    )
    if not zkp_ok:
        raise ValueError(f"Verifikasi ZKP Consent Gate gagal: {zkp_msg}")

    cawg_assertion = build_cawg_identity_assertion(
        subject_did=ident_row.did,
        zkp_proof_json=tok_row.zkp_proof_json,
    )
    tok_row.used = True
    db.flush()
    return cawg_assertion, ident_row.did


def sign_organic(
    image_bytes: bytes,
    filename: str = "organic.jpg",
    db: Session | None = None,
    consent_token_id: str | None = None,
) -> tuple[bytes, dict[str, Any]]:
    """Sign an authentic organic photo using `certs/trusted_camera.crt` (ES256).

    Sets `trainedAlgorithmicMedia = false`, attaches a cryptographically signed local TSA assertion,
    and optionally attaches a verified `cawg.identity` v1.3 assertion when `consent_token_id` is provided.
    """
    settings = get_settings()
    mime_type = detect_mime_type(image_bytes, filename)
    manifest_id = f"urn:uuid:c2pa-organic-{uuid.uuid4()}"
    content_sha256, phash = compute_hashes(image_bytes)
    tsa_token = create_local_tsa_token(manifest_id=manifest_id, content_sha256=content_sha256)

    cawg_assertion: dict[str, Any] | None = None
    cawg_valid = False
    cawg_subject_did: str | None = None
    if consent_token_id:
        if db is None:
            raise ValueError("Session DB wajib tersedia untuk memvalidasi consent_token_id pada sign_organic.")
        cawg_assertion, cawg_subject_did = _validate_and_consume_consent_token(consent_token_id, db)
        cawg_valid = True

    assertions: list[dict[str, Any]] = [
        {
            "label": "c2pa.actions",
            "data": {
                "actions": [
                    {
                        "action": "c2pa.created",
                        "digitalSourceType": IPTC_DIGITAL_CAPTURE,
                        "softwareAgent": "SovereignCamera Hardware ISP [LOCAL_PSRE_SIMULATION]",
                    }
                ]
            },
        },
        {
            "label": "sovereign.provenance",
            "data": {
                "manifest_id": manifest_id,
                "trainedAlgorithmicMedia": False,
                "signer_role": "TRUSTED_DEVICE",
                "psre_mode": settings.psre_mode,
                "tsa_mode": settings.tsa_mode,
                "cawg_identity_valid": cawg_valid,
                "cawg_subject_did": cawg_subject_did,
                "content_sha256": content_sha256,
                "perceptual_hash": phash,
            },
        },
        {
            "label": "sovereign.tsa.timestamp",
            "data": tsa_token,
        },
    ]

    if cawg_assertion is not None:
        assertions.append(
            {
                "label": "sovereign.cawg.identity",
                "data": cawg_assertion,
            }
        )

    manifest_def: dict[str, Any] = {
        "claim_generator": "SovereignCamera-Device/1.0",
        "title": filename,
        "format": mime_type,
        "assertions": assertions,
    }

    signed_bytes = _sign_c2pa_bytes(
        image_bytes=image_bytes,
        mime_type=mime_type,
        manifest_def=manifest_def,
        chain_path=settings.resolve_path(settings.device_chain),
        key_path=settings.resolve_path(settings.device_key),
    )

    if db is not None and cawg_assertion is not None:
        db.commit()

    meta = {
        "manifest_id": manifest_id,
        "claim_generator": "SovereignCamera-Device/1.0",
        "trained_algorithmic_media": False,
        "cawg_identity_attached": cawg_assertion is not None,
        "cawg_identity_valid": cawg_valid,
        "cawg_subject_did": cawg_subject_did,
        "watermark_embedded": False,
        "watermark_alg": None,
        "watermark_value": None,
        "tsa_timestamp": tsa_token["timestamp"],
    }
    return signed_bytes, meta


# Backwards-compatible alias
sign_organic_image = sign_organic


def sign_ai_dual_binding(
    image_bytes: bytes,
    filename: str,
    db: Session,
    consent_token_id: str | None = None,
    embed_watermark: bool = True,
) -> tuple[bytes, dict[str, Any]]:
    """Sign a generative AI image with Mandatory Dual-Binding:
    1. Consent Gate: validate one-time `token_id` & Schnorr ZKP (`cawg.identity` v1.3) if supplied
    2. Soft Binding: embed invisible TrustMark neural watermark into pixels prior to JUMBF hashing
    3. Hard Binding: sign C2PA JUMBF with `certs/ai_provider.crt` (`trainedAlgorithmicMedia=true`)
    4. Soft-Binding Registry: persist `(manifest_id, alg, watermark_value, content_sha256, perceptual_hash, manifest_json)`
    """
    settings = get_settings()
    mime_type = detect_mime_type(image_bytes, filename)
    out_fmt = "PNG" if mime_type == "image/png" else "JPEG"

    # Step 1: Optional Consent Gate check (one-time ZKP token)
    cawg_assertion: dict[str, Any] | None = None
    cawg_valid = False
    cawg_subject_did: str | None = None

    if consent_token_id:
        cawg_assertion, cawg_subject_did = _validate_and_consume_consent_token(consent_token_id, db)
        cawg_valid = True

    # Step 2: Embed Soft-Binding TrustMark watermark BEFORE C2PA JUMBF signing
    # (Preserves cryptographic c2pa.hash.data integrity on the final signed image!)
    wm_alg: str | None = None
    wm_value: str | None = None
    working_bytes = image_bytes

    if embed_watermark:
        wm_adapter = get_watermark_adapter("image")
        wm_result = wm_adapter.embed(image_bytes, output_format=out_fmt)
        working_bytes = wm_result.watermarked_bytes
        wm_alg = wm_result.alg
        wm_value = wm_result.watermark_value
        mime_type = detect_mime_type(working_bytes, filename)

    manifest_id = f"urn:uuid:c2pa-manifest-{uuid.uuid4()}"
    content_sha256, phash = compute_hashes(working_bytes)
    tsa_token = create_local_tsa_token(manifest_id=manifest_id, content_sha256=content_sha256)

    assertions: list[dict[str, Any]] = [
        {
            "label": "c2pa.actions",
            "data": {
                "actions": [
                    {
                        "action": "c2pa.created",
                        "digitalSourceType": IPTC_TRAINED_ALGORITHMIC,
                        "softwareAgent": "SovereignAI-Provider/1.0 [LOCAL_PSRE_SIMULATION]",
                    }
                ]
            },
        },
        {
            "label": "sovereign.provenance",
            "data": {
                "manifest_id": manifest_id,
                "trainedAlgorithmicMedia": True,
                "signer_role": "AI_PROVIDER",
                "psre_mode": settings.psre_mode,
                "tsa_mode": settings.tsa_mode,
                "watermark_alg": wm_alg,
                "watermark_value": wm_value,
                "cawg_identity_valid": cawg_valid,
                "cawg_subject_did": cawg_subject_did,
                "content_sha256": content_sha256,
                "perceptual_hash": phash,
            },
        },
        {
            "label": "sovereign.tsa.timestamp",
            "data": tsa_token,
        },
    ]

    if cawg_assertion is not None:
        # Embed exact Section 4.A `cawg.identity` v1.3 JSON payload inside a hash-bound JUMBF assertion
        # (`sovereign.cawg.identity` avoids c2pa-rs 0.38's strict binary COSE counter-sig parser on raw JSON)
        assertions.append(
            {
                "label": "sovereign.cawg.identity",
                "data": cawg_assertion,
            }
        )

    manifest_def: dict[str, Any] = {
        "claim_generator": "SovereignAI-Provider/1.0",
        "title": filename,
        "format": mime_type,
        "assertions": assertions,
    }

    signed_bytes = _sign_c2pa_bytes(
        image_bytes=working_bytes,
        mime_type=mime_type,
        manifest_def=manifest_def,
        chain_path=settings.resolve_path(settings.ai_provider_chain),
        key_path=settings.resolve_path(settings.ai_provider_key),
    )

    signed_sha256, signed_phash = compute_hashes(signed_bytes)

    # Step 4: Register in National Soft-Binding Resolution Registry
    if embed_watermark and wm_alg and wm_value:
        manifest_record_json = {
            "manifest_id": manifest_id,
            "claim_generator": "SovereignAI-Provider/1.0",
            "trainedAlgorithmicMedia": True,
            "signer_role": "AI_PROVIDER",
            "signer_cn": "SovereignAI Provider v1.0 [LOCAL_PSRE_SIMULATION]",
            "cawg_identity_present": cawg_assertion is not None,
            "cawg_identity_valid": cawg_valid,
            "cawg_subject_did": cawg_subject_did,
            "cawg_identity": cawg_assertion,
            "tsa_timestamp": tsa_token["timestamp"],
            "tsa_token": tsa_token,
            "psre_mode": settings.psre_mode,
            "tsa_mode": settings.tsa_mode,
            "watermark_alg": wm_alg,
            "watermark_value": wm_value,
        }
        reg_row = SoftBindingRegistry(
            manifest_id=manifest_id,
            alg=wm_alg,
            watermark_value=wm_value,
            content_sha256=signed_sha256,
            perceptual_hash=signed_phash,
            manifest_json=manifest_record_json,
        )
        db.add(reg_row)

    db.commit()

    meta = {
        "manifest_id": manifest_id,
        "claim_generator": "SovereignAI-Provider/1.0",
        "trained_algorithmic_media": True,
        "cawg_identity_attached": cawg_assertion is not None,
        "cawg_identity_valid": cawg_valid,
        "watermark_embedded": embed_watermark,
        "watermark_alg": wm_alg,
        "watermark_value": wm_value,
        "tsa_timestamp": tsa_token["timestamp"],
    }
    return signed_bytes, meta


# Backwards-compatible alias
sign_ai_image = sign_ai_dual_binding


def _hamming_distance_bits(a: str, b: str) -> int:
    if len(a) != len(b):
        return 999
    return sum(ch1 != ch2 for ch1, ch2 in zip(a, b))


def resolve_soft_binding(
    db: Session,
    alg: str,
    hint_value: str,
    max_hamming_distance: int = 3,
) -> SoftBindingMatchResponse:
    """Resolve a soft-binding watermark payload against `soft_binding_registry` (SPEC Section 4.B)."""
    exact_row = db.execute(
        select(SoftBindingRegistry).where(
            SoftBindingRegistry.alg == alg,
            SoftBindingRegistry.watermark_value == hint_value,
        )
    ).scalar_one_or_none()

    matched_row = exact_row
    best_dist = 0 if exact_row is not None else 999

    if matched_row is None:
        candidates = (
            db.execute(select(SoftBindingRegistry).where(SoftBindingRegistry.alg == alg))
            .scalars()
            .all()
        )
        for cand in candidates:
            dist = _hamming_distance_bits(hint_value, cand.watermark_value)
            if dist <= max_hamming_distance and dist < best_dist:
                best_dist = dist
                matched_row = cand

    if matched_row is None:
        return SoftBindingMatchResponse(matched=False)

    mj = matched_row.manifest_json
    # Dynamically re-verify cawg.identity if attached (in case DID was revoked after signing!)
    cawg_valid = False
    cawg_assertion = mj.get("cawg_identity")
    if isinstance(cawg_assertion, dict):
        cawg_valid, _, _ = _verify_cawg_assertion_against_db(cawg_assertion, db)

    recovered = RecoveredManifestSummary(
        claim_generator=str(mj.get("claim_generator", "Unknown")),
        trainedAlgorithmicMedia=bool(mj.get("trainedAlgorithmicMedia", True)),
        cawg_identity_valid=cawg_valid,
        tsa_timestamp=str(mj.get("tsa_timestamp", "")),
        signer_cn=mj.get("signer_cn"),
        subject_did=mj.get("cawg_subject_did"),
        manifest_full=mj,
    )
    return SoftBindingMatchResponse(
        matched=True,
        manifestId=matched_row.manifest_id,
        endpoint=f"/api/registry/manifests/{matched_row.manifest_id}",
        recoveredManifest=recovered,
        hamming_distance=best_dist,
    )


def _verify_cawg_assertion_against_db(
    cawg_assertion: dict[str, Any],
    db: Session,
) -> tuple[bool, str | None, str | None]:
    """Cryptographically verify a `cawg.identity` v1.3 assertion against VaultIdentity & ConsentToken."""
    try:
        data = cawg_assertion.get("data", cawg_assertion)
        subject_did = str(data["subject_did"])
        zkp_proof = dict(data["zkp_consent_proof"])
        token_id = str(zkp_proof["token_id"])
    except Exception:
        return False, None, None

    ident = db.execute(select(VaultIdentity).where(VaultIdentity.did == subject_did)).scalar_one_or_none()
    if ident is None or ident.revoked:
        return False, subject_did, token_id

    if not is_valid_uuid(token_id):
        return False, subject_did, token_id
    tok_row = db.execute(select(ConsentToken).where(ConsentToken.token_id == token_id)).scalar_one_or_none()
    if tok_row is None or tok_row.subject_did != subject_did:
        return False, subject_did, token_id

    valid, _ = verify_schnorr_zkp(
        public_key_pem=ident.public_key_pem,
        subject_did=subject_did,
        scope=tok_row.scope,
        zkp_proof=zkp_proof,
        check_expiry=False,  # Token was verified live at signing time; revocation still checked above
    )
    return valid, subject_did, token_id


def _verify_signer_cert_chain(
    signature_info: dict[str, Any],
    success_codes: set[str],
    failure_codes: set[str],
    validation_state: str,
) -> tuple[bool, str | None, str | None, str]:
    """Verify signer certificate against local PSrE Sandbox Root CA via c2pa-rs trust anchor + X.509 role."""
    settings = get_settings()
    root_cert = x509.load_pem_x509_certificate(settings.resolve_path(settings.root_ca_cert).read_bytes())
    dev_cert, dev_cn, _dev_ou, dev_serial = _load_cert_info(settings.resolve_path(settings.device_cert))
    ai_cert, ai_cn, _ai_ou, ai_serial = _load_cert_info(settings.resolve_path(settings.ai_provider_cert))

    issuer = signature_info.get("issuer")
    cn = signature_info.get("common_name")
    serial_raw = str(signature_info.get("cert_serial_number", "")).lower().replace(":", "").lstrip("0")

    # Cryptographic trust anchor MUST pass inside c2pa-rs (prevents spoofed self-signed CN attacks!)
    c2pa_trusted = (
        validation_state == "Trusted"
        and "signingCredential.trusted" in success_codes
        and not any("signingCredential." in f for f in failure_codes)
    )
    if not c2pa_trusted:
        return False, issuer, cn, "UNKNOWN"

    def _serial_matches(expected_hex: str) -> bool:
        if not serial_raw:
            return False
        if serial_raw == expected_hex.lstrip("0"):
            return True
        try:
            return format(int(serial_raw), "x").lstrip("0") == expected_hex.lstrip("0")
        except ValueError:
            return False

    if _serial_matches(dev_serial) or (cn and cn == dev_cn):
        ok = _verify_cert_signed_by_root(dev_cert, root_cert)
        return ok, issuer or str(root_cert.subject.rfc4514_string()), cn or dev_cn, "TRUSTED_DEVICE"

    if _serial_matches(ai_serial) or (cn and cn == ai_cn):
        ok = _verify_cert_signed_by_root(ai_cert, root_cert)
        return ok, issuer or str(root_cert.subject.rfc4514_string()), cn or ai_cn, "AI_PROVIDER"

    return True, issuer, cn, "UNKNOWN"


_KNOWN_AI_GENERATORS: tuple[tuple[str, str], ...] = (
    ("openai", "OpenAI"),
    ("chatgpt", "OpenAI ChatGPT"),
    ("dall-e", "OpenAI DALL-E"),
    ("dalle", "OpenAI DALL-E"),
    ("firefly", "Adobe Firefly"),
    ("midjourney", "Midjourney"),
    ("stable diffusion", "Stable Diffusion"),
    ("comfyui", "ComfyUI"),
    ("novelai", "NovelAI"),
    ("invokeai", "InvokeAI"),
    ("fooocus", "Fooocus"),
    ("imagen", "Google Imagen"),
    ("synthid", "Google SynthID"),
    ("black forest labs", "Black Forest Labs Flux"),
    ("bing image creator", "Microsoft Bing Image Creator"),
    ("microsoft designer", "Microsoft Designer"),
    ("meta ai", "Meta AI"),
    ("ideogram", "Ideogram AI"),
    ("leonardo", "Leonardo AI"),
    ("runway", "Runway"),
)


def _detect_ai_from_manifest_store(
    manifest_store: dict[str, Any],
    active_manifest: dict[str, Any],
    assertion_map: dict[str, dict[str, Any]],
    role: str,
    sig_info: dict[str, Any],
) -> bool | None:
    """Detect generative AI provenance across C2PA v1/v2 actions, ingredients, and generator claims."""
    trained_ai: bool | None = None
    saw_organic_capture = False

    def _scan_actions_dict(data: dict[str, Any]) -> None:
        nonlocal trained_ai, saw_organic_capture
        for list_key in ("actions", "templates"):
            for act in data.get(list_key, []) or []:
                if not isinstance(act, dict):
                    continue
                dst = str(act.get("digitalSourceType", "")).lower()
                if any(
                    tok in dst
                    for tok in (
                        "trainedalgorithmicmedia",  # covers trainedAlgorithmicMedia & compositeWithTrainedAlgorithmicMedia
                        "algorithmicmedia",
                        "algorithmicallyenhanced",
                        "virtualrecording",
                    )
                ):
                    trained_ai = True
                elif any(
                    tok in dst
                    for tok in ("digitalcapture", "computationalcapture", "negativescan", "positivescan")
                ):
                    saw_organic_capture = True

    # 1. Scan active manifest assertions
    for lbl, data in assertion_map.items():
        if lbl.startswith("c2pa.actions") and isinstance(data, dict):
            _scan_actions_dict(data)

    # 2. Scan ingredient/parent manifests inside the store (catches AI image later cropped/resized)
    for mf in (manifest_store.get("manifests") or {}).values():
        if not isinstance(mf, dict):
            continue
        for item in mf.get("assertions", []) or []:
            if isinstance(item, dict) and str(item.get("label", "")).startswith("c2pa.actions"):
                d = item.get("data")
                if isinstance(d, dict):
                    _scan_actions_dict(d)

    # 3. Sovereign explicit provenance assertion or local AI_PROVIDER cert role
    sov_prov = assertion_map.get("sovereign.provenance", {})
    if "trainedAlgorithmicMedia" in sov_prov:
        trained_ai = bool(sov_prov["trainedAlgorithmicMedia"])
    if role == "AI_PROVIDER":
        trained_ai = True

    # 4. Fallback: check claim_generator / claim_generator_info / signer organization for unambiguous AI tools
    if trained_ai is None:
        gen_blobs = [
            str(active_manifest.get("claim_generator") or ""),
            json.dumps(active_manifest.get("claim_generator_info") or []),
            str(sig_info.get("issuer") or ""),
            str(sig_info.get("common_name") or ""),
        ]
        combined_low = " ".join(gen_blobs).lower()
        if any(marker in combined_low for marker, _label in _KNOWN_AI_GENERATORS):
            trained_ai = True
        elif saw_organic_capture:
            trained_ai = False

    return trained_ai


def _inspect_embedded_ai_metadata(image_bytes: bytes) -> tuple[bool, str | None]:
    """Inspect internal EXIF, XMP, and PNG text chunks for explicit generative AI provenance.

    Strictly inspects embedded file metadata only (NEVER inspects filename — Rule 2).
    """
    # 1. Raw XMP IPTC DigitalSourceType scan (e.g. Google Imagen / Gemini / Adobe XMP without JUMBF)
    head_tail = image_bytes[:65536] + (image_bytes[-32768:] if len(image_bytes) > 65536 else b"")
    low_bytes = head_tail.lower()
    if (
        b"digitalsourcetype" in low_bytes
        and (
            b"trainedalgorithmicmedia" in low_bytes
            or b"compositewithtrainedalgorithmicmedia" in low_bytes
            or b"algorithmicmedia" in low_bytes
        )
    ):
        return True, "XMP IPTC DigitalSourceType (trainedAlgorithmicMedia)"

    try:
        pil_img = Image.open(io.BytesIO(image_bytes))
    except Exception:
        return False, None

    # 2. PNG text chunks (Automatic1111 / Forge / Fooocus / ComfyUI / NovelAI / Midjourney)
    info = pil_img.info or {}
    params_txt = str(info.get("parameters") or "")
    if "Steps:" in params_txt and ("Sampler:" in params_txt or "CFG scale:" in params_txt):
        return True, "Stable Diffusion Generation Parameters (PNG tEXt)"

    for comfy_key in ("prompt", "workflow"):
        val = str(info.get(comfy_key) or "")
        if any(node in val for node in ("KSampler", "CheckpointLoader", "UNETLoader", "FluxGuidance", "CLIPTextEncode")):
            return True, f"ComfyUI Diffusion Graph (PNG {comfy_key})"

    text_candidates: list[str] = []
    for k in ("Software", "Source", "Comment", "Description", "Author", "Disclaimer", "XML:com.adobe.xmp"):
        if k in info and isinstance(info[k], (str, bytes)):
            raw_v = info[k].decode("utf-8", errors="ignore") if isinstance(info[k], bytes) else info[k]
            text_candidates.append(raw_v)

    # 3. EXIF tags (0x0131 Software, 0x010E ImageDescription, 0x9286 UserComment, 0x9C9C XPComment)
    try:
        exif = pil_img.getexif()
        for tag_id in (0x0131, 0x010E, 0x9286, 0x9C9C):
            val = exif.get(tag_id)
            if val:
                raw_v = val.decode("utf-8", errors="ignore") if isinstance(val, bytes) else str(val)
                text_candidates.append(raw_v)
    except Exception:
        pass

    joined = " ".join(text_candidates)
    if "Steps:" in joined and ("Sampler:" in joined or "CFG scale:" in joined):
        return True, "Stable Diffusion EXIF Parameters"

    joined_low = joined.lower()
    for marker, label in _KNOWN_AI_GENERATORS:
        if marker in joined_low:
            return True, f"{label} (Embedded Metadata)"

    return False, None


def verify_manifest_or_recover(image_bytes: bytes, db: Session, filename: str = "") -> Path1C2paEvidence:
    """Read and verify C2PA JUMBF first; if stripped or corrupted, extract TrustMark and recover via registry.

    Runs independently of Path 2 Signal Forensics (Rule 4).
    NEVER inspects filename for decision outcomes (Rule 2).
    """
    t0 = time.perf_counter()
    settings = get_settings()
    ctx = _build_c2pa_context()
    mime_type = detect_mime_type(image_bytes, filename)
    notes: list[str] = []

    evidence = Path1C2paEvidence(
        psre_mode=settings.psre_mode,
        tsa_mode=settings.tsa_mode,
    )

    # 1. Inspect Hard-Binding C2PA JUMBF manifest via c2pa.Reader with trust anchor context
    manifest_store: dict[str, Any] | None = None
    try:
        reader = c2pa.Reader(mime_type, io.BytesIO(image_bytes), context=ctx)
        manifest_store = json.loads(reader.json())
    except c2pa.C2paError:
        manifest_store = None
    except Exception:
        manifest_store = None

    if manifest_store and manifest_store.get("active_manifest"):
        evidence.jumbf_present = True
        active_key = manifest_store["active_manifest"]
        active_manifest = manifest_store.get("manifests", {}).get(active_key, {})
        validation_state = str(manifest_store.get("validation_state", ""))

        val_results = (manifest_store.get("validation_results") or {}).get("activeManifest", {}) or {}
        success_codes = {str(s.get("code", "")) for s in (val_results.get("success") or [])}
        failure_codes = {str(s.get("code", "")) for s in (val_results.get("failure") or [])}
        legacy_status = manifest_store.get("validation_status") or []
        for s in legacy_status:
            code = str(s.get("code", ""))
            if code:
                failure_codes.add(code)

        sig_and_hash_ok = (
            "claimSignature.validated" in success_codes
            and "assertion.dataHash.match" in success_codes
            and not any(
                bad in code
                for code in failure_codes
                for bad in ("mismatch", "inaccessible", "malformed")
            )
        )
        evidence.jumbf_signature_valid = sig_and_hash_ok
        if not sig_and_hash_ok:
            notes.append(
                f"Integritas kriptografis JUMBF rusak/dimodifikasi (state={validation_state}, failures={sorted(failure_codes)})."
            )
        else:
            notes.append("Tanda tangan COSE & hash aset C2PA JUMBF terverifikasi utuh.")

        sig_info = active_manifest.get("signature_info", {}) or {}
        chain_ok, issuer, subject, role = _verify_signer_cert_chain(
            signature_info=sig_info,
            success_codes=success_codes,
            failure_codes=failure_codes,
            validation_state=validation_state,
        )
        evidence.cert_chain_valid = chain_ok
        evidence.cert_issuer = issuer
        evidence.cert_subject = subject

        # Inspect assertions inside active manifest
        assertions = active_manifest.get("assertions", []) or []
        assertion_map: dict[str, dict[str, Any]] = {}
        for item in assertions:
            lbl = str(item.get("label", ""))
            assertion_map[lbl] = item.get("data", {}) or {}

        # Determine trainedAlgorithmicMedia across C2PA v1/v2 actions, ingredients, and generator info
        trained_ai = _detect_ai_from_manifest_store(
            manifest_store=manifest_store,
            active_manifest=active_manifest,
            assertion_map=assertion_map,
            role=role,
            sig_info=sig_info,
        )
        evidence.trained_algorithmic_media = trained_ai

        if not chain_ok and sig_and_hash_ok and (issuer or subject):
            role = "EXTERNAL_AI_PROVIDER" if trained_ai is True else "EXTERNAL_SIGNER"
        evidence.signer_role = role

        if chain_ok:
            notes.append(f"Rantai sertifikat X.509 tepercaya terhadap Root CA ({settings.psre_mode}); peran={role}.")
        elif sig_and_hash_ok and (issuer or subject):
            notes.append(
                f"Tanda tangan C2PA utuh dari penerbit eksternal ({issuer or subject}); berada di luar Root CA {settings.psre_mode}."
            )
        else:
            notes.append("Rantai sertifikat X.509 penanda tangan TIDAK tepercaya atau gagal validasi Root CA.")

        # Verify Local TSA timestamp assertion OR standard C2PA RFC 3161 COSE timestamp
        tsa_data = assertion_map.get("sovereign.tsa.timestamp")
        cose_ts = sig_info.get("time")
        if isinstance(tsa_data, dict) and tsa_data:
            tsa_ok, ts_val = verify_local_tsa_token(tsa_data)
            evidence.tsa_valid = tsa_ok
            evidence.tsa_timestamp = ts_val
            if tsa_ok:
                notes.append(f"Stempel waktu TSA terverifikasi ({settings.tsa_mode}): {ts_val}.")
            else:
                notes.append("Stempel waktu TSA gagal verifikasi kriptografis.")
        elif "timeStamp.validated" in success_codes or "timeStamp.trusted" in success_codes:
            evidence.tsa_valid = True
            evidence.tsa_timestamp = str(cose_ts or "RFC3161-COSE-Verified")
            notes.append(f"Stempel waktu C2PA RFC 3161 COSE terverifikasi: {evidence.tsa_timestamp}.")
        elif cose_ts:
            evidence.tsa_valid = False
            evidence.tsa_timestamp = str(cose_ts)
            notes.append(f"Stempel waktu tanda tangan tercatat ({cose_ts}), tanpa validasi Root TSA.")
        else:
            notes.append("Assertion stempel waktu TSA tidak ditemukan di manifes.")

        # Verify cawg.identity v1.3 assertion if present (supports both `sovereign.cawg.identity` & `cawg.identity`)
        raw_cawg = assertion_map.get("sovereign.cawg.identity") or assertion_map.get("cawg.identity")
        if isinstance(raw_cawg, dict) and raw_cawg:
            evidence.cawg_identity_present = True
            cawg_inner = raw_cawg.get("data", raw_cawg)
            cawg_ok, subj_did, tok_id = _verify_cawg_assertion_against_db({"data": cawg_inner}, db)
            evidence.cawg_identity_valid = cawg_ok
            evidence.cawg_subject_did = subj_did
            evidence.cawg_token_id = tok_id
            if cawg_ok:
                notes.append(f"Otorisasi biometrik cawg.identity v1.3 (Schnorr ZKP) VALID untuk {subj_did}.")
            else:
                notes.append(f"Otorisasi cawg.identity v1.3 TIDAK VALID atau DID telah dicabut ({subj_did}).")
        elif trained_ai:
            notes.append("Konten AI terdeteksi TANPA assertion otorisasi ZKP cawg.identity.")

        evidence.manifest_summary = {
            "active_manifest": active_key,
            "claim_generator": active_manifest.get("claim_generator"),
            "title": active_manifest.get("title"),
            "validation_state": validation_state,
            "trainedAlgorithmicMedia": trained_ai,
            "signer_role": role,
            "cawg_identity_present": evidence.cawg_identity_present,
            "cawg_identity_valid": evidence.cawg_identity_valid,
            "tsa_timestamp": evidence.tsa_timestamp,
            "validation_success_codes": sorted(success_codes),
            "validation_failure_codes": sorted(failure_codes),
        }

    # 2. Always check TrustMark Soft-Binding when JUMBF is missing (metadata stripping recovery)
    #    or to verify watermark continuity
    wm_adapter = get_watermark_adapter("image")
    wm_res = wm_adapter.extract(image_bytes)
    if wm_res.detected and wm_res.watermark_value:
        evidence.soft_binding_detected = True
        evidence.soft_binding_alg = wm_res.alg
        evidence.soft_binding_value = wm_res.watermark_value
        notes.append(f"Tanda air neural tak kasatmata terdeteksi ({wm_res.alg}, ECC v{wm_res.ecc_version}).")

        match = resolve_soft_binding(db=db, alg=wm_res.alg, hint_value=wm_res.watermark_value)
        if match.matched and match.recoveredManifest is not None:
            evidence.soft_binding_recovered = True
            evidence.recovered_manifest_id = match.manifestId
            rec = match.recoveredManifest
            notes.append(
                f"Manifes C2PA dipulihkan via Soft-Binding Resolution API ({match.endpoint}, Hamming={match.hamming_distance})."
            )

            # If JUMBF was stripped or corrupted, populate recovered provenance facts cleanly
            if not evidence.jumbf_present or not evidence.jumbf_signature_valid:
                evidence.trained_algorithmic_media = rec.trainedAlgorithmicMedia
                evidence.cawg_identity_valid = rec.cawg_identity_valid
                evidence.cawg_identity_present = bool(rec.manifest_full.get("cawg_identity_present", False))
                evidence.cawg_subject_did = rec.subject_did
                evidence.tsa_timestamp = rec.tsa_timestamp
                tsa_token = rec.manifest_full.get("tsa_token")
                if isinstance(tsa_token, dict):
                    tsa_ok, _ = verify_local_tsa_token(tsa_token)
                    evidence.tsa_valid = tsa_ok
                evidence.signer_role = str(rec.manifest_full.get("signer_role", "AI_PROVIDER"))
                evidence.cert_subject = rec.signer_cn
                evidence.manifest_summary = {
                    "recovered_via": "POST /api/matches/byContent",
                    "manifest_id": match.manifestId,
                    "claim_generator": rec.claim_generator,
                    "trainedAlgorithmicMedia": rec.trainedAlgorithmicMedia,
                    "cawg_identity_valid": rec.cawg_identity_valid,
                    "tsa_timestamp": rec.tsa_timestamp,
                    "metadata_stripped": not evidence.jumbf_present,
                    "metadata_corrupted": evidence.jumbf_present and not evidence.jumbf_signature_valid,
                }
        else:
            notes.append("Sinyal watermark terdeteksi tetapi tidak terdaftar di Registri Soft-Binding Nasional.")

    if not evidence.jumbf_present and not evidence.soft_binding_recovered:
        ai_meta_found, ai_meta_source = _inspect_embedded_ai_metadata(image_bytes)
        if ai_meta_found:
            evidence.trained_algorithmic_media = True
            evidence.signer_role = "EMBEDDED_AI_METADATA"
            evidence.cert_issuer = ai_meta_source
            evidence.manifest_summary = {
                "detected_via": "Embedded EXIF/XMP/PNG AI Provenance",
                "ai_metadata_source": ai_meta_source,
                "trainedAlgorithmicMedia": True,
                "cawg_identity_valid": False,
            }
            notes.append(
                f"Metadata internal berkas ({ai_meta_source}) mendeklarasikan konten hasil AI generatif tanpa izin ZKP."
            )
        elif not evidence.soft_binding_detected:
            notes.append("Tidak ditemukan manifes C2PA JUMBF maupun sinyal soft-binding TrustMark.")

    evidence.verification_notes = notes
    evidence.path1_latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return evidence


# Backwards-compatible alias
inspect_path1_provenance = verify_manifest_or_recover

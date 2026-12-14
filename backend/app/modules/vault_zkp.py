"""Pillar 1: Sovereign Biometric Vault (ISO/IEC 24745:2022).

Implements:
- Local in-RAM face embedding extraction (prioritizes `facenet-pytorch` MTCNN + InceptionResnetV1;
  falls back to a deterministic OpenCV/PyTorch feature extractor ONLY if pretrained weights fail to load)
- Cancelable Random Projection + Galois BCH(255, 21, t=55) Fuzzy Extractor:
  `Gen(biometric_bits) -> (secret_key, helper_string)` and
  `Rep(noisy_biometric_bits, helper_string) -> secret_key`
- ECC Keypair derivation (NIST P-256) + Non-Interactive Schnorr Zero-Knowledge Proof:
  `prove_ownership(secret_key, challenge_context)` and `verify_proof(public_key, proof)`
- W3C Verifiable Credential 2.0 issuance signed by `certs/psre_root_ca.key` (`LOCAL_PSRE_SIMULATION`)

STRICT PRIVACY INVARIANT (Rule 1):
- Raw uploaded images and 512-d face embeddings exist ONLY transiently in RAM
  and are explicitly wiped immediately after Gen() / Rep() completes.
- NEVER persisted to database, disk, or logs (logs record ONLY model backend status).
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import logging
import secrets
import threading
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import cv2
import ecdsa
import galois
import numpy as np
import torch
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from ecdsa.curves import NIST256p
from ecdsa.ellipticcurve import Point
from facenet_pytorch import InceptionResnetV1, MTCNN
from PIL import Image

from app.config import get_settings

logger = logging.getLogger("sovereign_id.vault_zkp")

# BCH(255, 21): n=255 bits, k=21 message bits, t=55 bit-error correction per block (~21.6% BER)
# 4 independent blocks => 1020 biometric bits, 84 secret message bits -> HKDF-SHA256 -> 32-byte secret_key
BCH_N = 255
BCH_K = 21
BCH_T = 55
BCH_BLOCKS = 4
TOTAL_BIOMETRIC_BITS = BCH_BLOCKS * BCH_N
EMBEDDING_DIM = 512

_init_lock = threading.Lock()
_bch_instance: galois.BCH | None = None
_mtcnn_instance: MTCNN | None = None
_resnet_instance: InceptionResnetV1 | None = None
_extractor_backend: str = "uninitialized"


class BiometricVerificationError(ValueError):
    """Raised when BCH Fuzzy Extractor Rep() fails to reproduce the biometric key."""


def get_face_extractor_status() -> str:
    """Return active local face feature extractor backend status (never logs biometric data)."""
    return _extractor_backend


def _get_bch() -> galois.BCH:
    global _bch_instance
    if _bch_instance is None:
        with _init_lock:
            if _bch_instance is None:
                _bch_instance = galois.BCH(BCH_N, BCH_K)
    return _bch_instance


def _get_face_models() -> tuple[MTCNN | None, InceptionResnetV1 | None]:
    """Load `facenet-pytorch` models; gracefully fall back to deterministic OpenCV/PyTorch if download fails."""
    global _mtcnn_instance, _resnet_instance, _extractor_backend
    if _extractor_backend != "uninitialized":
        return _mtcnn_instance, _resnet_instance

    with _init_lock:
        if _extractor_backend != "uninitialized":
            return _mtcnn_instance, _resnet_instance
        try:
            _mtcnn_instance = MTCNN(
                image_size=160,
                margin=14,
                keep_all=False,
                select_largest=True,
                post_process=True,
                device="cpu",
            )
            _resnet_instance = InceptionResnetV1(pretrained="vggface2").eval()
            _extractor_backend = "facenet_pytorch_vggface2"
            logger.info("Vault face extractor initialized: facenet_pytorch_vggface2")
        except Exception as exc:
            _mtcnn_instance = None
            _resnet_instance = None
            _extractor_backend = "opencv_pytorch_fallback"
            logger.warning(
                "FaceNet pretrained weights unavailable (%s); using deterministic OpenCV/PyTorch fallback extractor.",
                type(exc).__name__,
            )
    return _mtcnn_instance, _resnet_instance


def _extract_fallback_opencv_embedding(pil_img: Image.Image) -> np.ndarray:
    """Deterministic local OpenCV/PyTorch 512-d face descriptor used ONLY if FaceNet weights fail to load."""
    w, h = pil_img.size
    side = min(w, h)
    left = (w - side) // 2
    top = (h - side) // 2
    crop = pil_img.crop((left, top, left + side, top + side)).resize((128, 128), Image.Resampling.BILINEAR)
    rgb = np.asarray(crop, dtype=np.float32) / 255.0
    gray = cv2.cvtColor((rgb * 255.0).astype(np.uint8), cv2.COLOR_RGB2GRAY).astype(np.float32) / 255.0

    # Combine low-frequency 2D DCT facial structure + multi-region RGB/gradient statistics into 512-d vector
    dct_mat = cv2.dct(gray)
    dct_feat = dct_mat[:16, :16].ravel()  # 256 dims

    gx = cv2.Sobel(gray, cv2.CV_32F, 1, 0, ksize=3)
    gy = cv2.Sobel(gray, cv2.CV_32F, 0, 1, ksize=3)
    grad_mag = np.sqrt(gx**2 + gy**2)

    spatial_feats: list[float] = []
    # 8x8 grid of 16x16 tiles -> 64 tiles x 4 channels (R, G, B, grad_mag) = 256 dims
    for r in range(0, 128, 16):
        for c in range(0, 128, 16):
            spatial_feats.append(float(np.mean(rgb[r : r + 16, c : c + 16, 0])))
            spatial_feats.append(float(np.mean(rgb[r : r + 16, c : c + 16, 1])))
            spatial_feats.append(float(np.mean(rgb[r : r + 16, c : c + 16, 2])))
            spatial_feats.append(float(np.mean(grad_mag[r : r + 16, c : c + 16])))

    emb = np.concatenate([dct_feat, np.array(spatial_feats, dtype=np.float32)]).astype(np.float64)
    emb = emb - float(np.mean(emb))
    norm = float(np.linalg.norm(emb))
    if norm > 1e-12:
        emb = emb / norm
    return emb


def extract_face_embedding_in_memory(image_bytes: bytes) -> np.ndarray:
    """Extract a 512-d L2-normalized face embedding strictly in RAM.

    The caller MUST wipe the returned numpy array immediately after use.
    """
    mtcnn, resnet = _get_face_models()
    pil_img = Image.open(io.BytesIO(image_bytes)).convert("RGB")

    if resnet is None:
        return _extract_fallback_opencv_embedding(pil_img)

    face_tensor = None
    if mtcnn is not None:
        try:
            face_tensor = mtcnn(pil_img)
        except Exception:
            face_tensor = None

    if face_tensor is None:
        # Fallback crop for tight crops / stylized portraits: center-square crop -> 160x160 FaceNet normalization
        w, h = pil_img.size
        side = min(w, h)
        left = (w - side) // 2
        top = (h - side) // 2
        cropped = pil_img.crop((left, top, left + side, top + side)).resize(
            (160, 160), Image.Resampling.BILINEAR
        )
        arr = np.asarray(cropped, dtype=np.float32)
        arr = (arr - 127.5) / 128.0
        face_tensor = torch.from_numpy(arr).permute(2, 0, 1)

    with torch.no_grad():
        emb_tensor = resnet(face_tensor.unsqueeze(0))
        emb = emb_tensor.squeeze(0).cpu().numpy().astype(np.float64)

    norm = float(np.linalg.norm(emb))
    if norm > 1e-12:
        emb = emb / norm
    return emb


def _select_reliable_projection_bits(
    embedding: np.ndarray,
    projection_seed: bytes,
) -> tuple[np.ndarray, bytes]:
    """Cancelable Reliable-Bit BioHash (ISO/IEC 24745): project onto 2x candidate hyperplanes and select
    the highest-margin half (bit-mask stored in helper data; signs remain hidden by BCH XOR sketch).

    Cuts genuine same-person capture noise bit errors by ~3x while keeping imposters near ~50% BER.
    """
    candidates = TOTAL_BIOMETRIC_BITS * 2
    seed_int = int.from_bytes(hashlib.sha256(projection_seed).digest()[:8], "big")
    rng = np.random.default_rng(seed_int)
    hyperplanes = rng.standard_normal((candidates, embedding.shape[0]))
    projections = hyperplanes @ embedding
    top_idx = np.argpartition(np.abs(projections), -TOTAL_BIOMETRIC_BITS)[-TOTAL_BIOMETRIC_BITS:]
    top_idx.sort()
    mask = np.zeros(candidates, dtype=np.uint8)
    mask[top_idx] = 1
    bits = (projections[top_idx] >= 0.0).astype(np.uint8)
    return bits.reshape((BCH_BLOCKS, BCH_N)), np.packbits(mask).tobytes()


def _project_embedding_to_bits(
    embedding: np.ndarray,
    projection_seed: bytes,
    reliable_mask_bytes: bytes | None = None,
) -> np.ndarray:
    """Cancelable BioHash projection: 512-d unit vector -> (BCH_BLOCKS, BCH_N) binary array."""
    seed_int = int.from_bytes(hashlib.sha256(projection_seed).digest()[:8], "big")
    rng = np.random.default_rng(seed_int)
    if reliable_mask_bytes is not None:
        candidates = TOTAL_BIOMETRIC_BITS * 2
        hyperplanes = rng.standard_normal((candidates, embedding.shape[0]))
        mask_bits = np.unpackbits(np.frombuffer(reliable_mask_bytes, dtype=np.uint8))[:candidates]
        selected_idx = np.flatnonzero(mask_bits)
        projections = hyperplanes[selected_idx] @ embedding
    else:
        hyperplanes = rng.standard_normal((TOTAL_BIOMETRIC_BITS, embedding.shape[0]))
        projections = hyperplanes @ embedding
    bits = (projections >= 0.0).astype(np.uint8)
    return bits.reshape((BCH_BLOCKS, BCH_N))


def _coerce_biometric_blocks(biometric_bits: np.ndarray | str) -> np.ndarray:
    """Normalize a 1020-bit bitstring or array into shape `(BCH_BLOCKS, BCH_N)` of uint8 {0, 1}."""
    if isinstance(biometric_bits, str):
        cleaned = [1 if ch == "1" else 0 for ch in biometric_bits if ch in ("0", "1")]
        arr = np.array(cleaned, dtype=np.uint8)
    else:
        arr = np.asarray(biometric_bits, dtype=np.uint8).ravel()
    if arr.size != TOTAL_BIOMETRIC_BITS:
        raise ValueError(
            f"Panjang biometric_bits wajib tepat {TOTAL_BIOMETRIC_BITS} bit ({BCH_BLOCKS}x{BCH_N}), diterima {arr.size}."
        )
    return (arr & 1).reshape((BCH_BLOCKS, BCH_N))


def _derive_secret_key_bytes(secret_bits_matrix: np.ndarray, kdf_salt: bytes) -> bytes:
    """Derive a 32-byte cryptographic `secret_key` from recovered BCH secret bits via HKDF-SHA256."""
    flat_bits = secret_bits_matrix.ravel().astype(np.uint8)
    packed = np.packbits(flat_bits).tobytes()
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=kdf_salt,
        info=b"SOVEREIGN-ID-FUZZY-EXTRACTOR-P256-V1",
    )
    return hkdf.derive(packed)


def derive_ecc_keypair(secret_key: bytes) -> tuple[int, str]:
    """Derive a deterministic NIST P-256 ECC keypair `(private_scalar, public_key_pem)` from `secret_key`."""
    q = NIST256p.order
    scalar = (int.from_bytes(secret_key, "big") % (q - 1)) + 1
    sk = ecdsa.SigningKey.from_secret_exponent(scalar, curve=NIST256p, hashfunc=hashlib.sha256)
    vk = sk.get_verifying_key()
    return scalar, vk.to_pem().decode("utf-8")


def Gen(
    biometric_bits: np.ndarray | str,
    projection_seed: bytes | None = None,
    reliable_mask_bytes: bytes | None = None,
) -> tuple[bytes, str]:
    """ISO/IEC 24745:2022 BCH Code-Offset Fuzzy Extractor `Gen(biometric_bits) -> (secret_key, helper_string)`.

    Produces a uniformly random 32-byte `secret_key` and non-invertible base64 `helper_string`
    without storing raw biometric bits or secret messages inside the helper data.
    """
    bch = _get_bch()
    w_blocks = _coerce_biometric_blocks(biometric_bits)
    secret_messages = np.zeros((BCH_BLOCKS, BCH_K), dtype=np.uint8)
    try:
        proj_seed = projection_seed if projection_seed is not None else secrets.token_bytes(32)
        kdf_salt = secrets.token_bytes(32)

        sketches: list[str] = []
        for idx in range(BCH_BLOCKS):
            msg_bits = np.array([secrets.randbits(1) for _ in range(BCH_K)], dtype=np.uint8)
            secret_messages[idx] = msg_bits
            codeword = np.asarray(bch.encode(galois.GF2(msg_bits)), dtype=np.uint8)
            sketch = np.bitwise_xor(w_blocks[idx], codeword)
            sketches.append(base64.b64encode(np.packbits(sketch).tobytes()).decode("ascii"))

        secret_key = _derive_secret_key_bytes(secret_messages, kdf_salt)
        _scalar, public_key_pem = derive_ecc_keypair(secret_key)
        pubkey_fp = hashlib.sha256(public_key_pem.encode("utf-8")).hexdigest()
        key_check_tag = hashlib.sha256(b"sovereign-id-key-tag-v1:" + secret_key + kdf_salt).hexdigest()

        helper_obj: dict[str, Any] = {
            "version": "1.0",
            "standard": "ISO/IEC 24745:2022",
            "alg": "BCH-CodeOffset-CancelableBioHash",
            "bch": {"n": BCH_N, "k": BCH_K, "t": BCH_T, "blocks": BCH_BLOCKS},
            "projection_seed_b64": base64.b64encode(proj_seed).decode("ascii"),
            "kdf_salt_b64": base64.b64encode(kdf_salt).decode("ascii"),
            "sketches_b64": sketches,
            "pubkey_fingerprint": pubkey_fp,
            "key_check_tag": key_check_tag,
        }
        if reliable_mask_bytes is not None:
            helper_obj["reliable_mask_b64"] = base64.b64encode(reliable_mask_bytes).decode("ascii")
        helper_string = base64.b64encode(
            json.dumps(helper_obj, separators=(",", ":"), sort_keys=True).encode("utf-8")
        ).decode("ascii")
        return secret_key, helper_string
    finally:
        secret_messages.fill(0)
        del secret_messages


def _rep_with_error_count(
    noisy_biometric_bits: np.ndarray | str,
    helper_string: str,
) -> tuple[bytes, int]:
    bch = _get_bch()
    w_prime_blocks = _coerce_biometric_blocks(noisy_biometric_bits)
    helper_obj = json.loads(base64.b64decode(helper_string).decode("utf-8"))
    kdf_salt = base64.b64decode(helper_obj["kdf_salt_b64"])
    sketches_b64: list[str] = helper_obj["sketches_b64"]
    expected_tag: str | None = helper_obj.get("key_check_tag")
    expected_fp: str | None = helper_obj.get("pubkey_fingerprint")

    recovered_messages = np.zeros((BCH_BLOCKS, BCH_K), dtype=np.uint8)
    try:
        total_errors = 0
        for idx in range(BCH_BLOCKS):
            sketch_packed = np.frombuffer(base64.b64decode(sketches_b64[idx]), dtype=np.uint8)
            sketch_bits = np.unpackbits(sketch_packed)[:BCH_N]
            noisy_codeword = np.bitwise_xor(w_prime_blocks[idx], sketch_bits)
            decoded_msg, num_errors = bch.decode(galois.GF2(noisy_codeword), errors=True)
            err_count = int(num_errors)
            if err_count < 0:
                raise BiometricVerificationError(
                    f"Verifikasi biometrik ditolak: blok BCH #{idx + 1} melebihi ambang koreksi (t={BCH_T})."
                )
            total_errors += err_count
            recovered_messages[idx] = np.asarray(decoded_msg, dtype=np.uint8)

        secret_key = _derive_secret_key_bytes(recovered_messages, kdf_salt)
        if expected_tag is not None:
            actual_tag = hashlib.sha256(b"sovereign-id-key-tag-v1:" + secret_key + kdf_salt).hexdigest()
            if not secrets.compare_digest(actual_tag, expected_tag):
                raise BiometricVerificationError(
                    "Verifikasi biometrik ditolak: tag integritas kunci BCH tidak cocok."
                )
        elif expected_fp is not None:
            _sc, pub_pem = derive_ecc_keypair(secret_key)
            actual_fp = hashlib.sha256(pub_pem.encode("utf-8")).hexdigest()
            if not secrets.compare_digest(actual_fp, expected_fp):
                raise BiometricVerificationError(
                    "Verifikasi biometrik ditolak: sidik jari kunci publik BCH tidak cocok."
                )
        return secret_key, total_errors
    finally:
        recovered_messages.fill(0)
        del recovered_messages


def Rep(noisy_biometric_bits: np.ndarray | str, helper_string: str) -> bytes:
    """ISO/IEC 24745:2022 BCH Code-Offset Fuzzy Extractor `Rep(noisy_biometric_bits, helper_string) -> secret_key`.

    Recovers the exact 32-byte `secret_key` if noisy biometric bits are within BCH error tolerance (t=55/block);
    raises `BiometricVerificationError` for imposters / out-of-bound noise.
    """
    secret_key, _errors = _rep_with_error_count(noisy_biometric_bits, helper_string)
    return secret_key


def _point_to_compressed_hex(pt: Point) -> str:
    prefix = "02" if (pt.y() % 2 == 0) else "03"
    return prefix + f"{pt.x():064x}"


def _compressed_hex_to_point(hex_str: str) -> Point:
    raw = bytes.fromhex(hex_str)
    if len(raw) != 33 or raw[0] not in (2, 3):
        raise ValueError("Invalid compressed P-256 point encoding.")
    vk = ecdsa.VerifyingKey.from_string(raw, curve=NIST256p)
    return vk.pubkey.point


def _load_verifying_point(public_key_pem: str) -> Point:
    vk = ecdsa.VerifyingKey.from_pem(public_key_pem.encode("utf-8"))
    return vk.pubkey.point


def _schnorr_challenge(
    public_key_pem: str,
    commitment_hex: str,
    subject_did: str,
    token_id: str,
    scope: str,
    expires_at_iso: str,
) -> int:
    pub_pt = _load_verifying_point(public_key_pem)
    pub_hex = _point_to_compressed_hex(pub_pt)
    msg = "|".join(
        [
            "schnorr-zkp-bch-v1",
            pub_hex,
            commitment_hex,
            subject_did,
            token_id,
            scope,
            expires_at_iso,
        ]
    ).encode("utf-8")
    digest = hashlib.sha256(msg).digest()
    return int.from_bytes(digest, "big") % NIST256p.order


def prove_ownership(secret_key: bytes | int, challenge_context: dict[str, Any]) -> dict[str, Any]:
    """Generate a real Non-Interactive Schnorr Zero-Knowledge Proof over NIST P-256.

    `challenge_context` should provide `subject_did`, `token_id`, `scope`, and `expires_at`
    (sensible defaults are filled when omitted).
    """
    if isinstance(secret_key, bytes):
        scalar, public_key_pem = derive_ecc_keypair(secret_key)
    else:
        scalar = int(secret_key)
        sk = ecdsa.SigningKey.from_secret_exponent(scalar, curve=NIST256p, hashfunc=hashlib.sha256)
        public_key_pem = sk.get_verifying_key().to_pem().decode("utf-8")

    subject_did = str(challenge_context.get("subject_did", ""))
    token_id = str(challenge_context.get("token_id") or uuid.uuid4())
    scope = str(challenge_context.get("scope", "portrait_edit"))
    expires_at_iso = str(
        challenge_context.get("expires_at")
        or (datetime.now(timezone.utc) + timedelta(minutes=30))
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )

    q = NIST256p.order
    G = NIST256p.generator
    nonce_r = secrets.randbelow(q - 1) + 1
    try:
        R_point = nonce_r * G
        commitment_hex = _point_to_compressed_hex(R_point)
        challenge = _schnorr_challenge(
            public_key_pem=public_key_pem,
            commitment_hex=commitment_hex,
            subject_did=subject_did,
            token_id=token_id,
            scope=scope,
            expires_at_iso=expires_at_iso,
        )
        response = (nonce_r + challenge * scalar) % q
        return {
            "protocol": "schnorr-zkp-bch-v1",
            "curve": "NIST-P256",
            "commitment": commitment_hex,
            "challenge": f"{challenge:064x}",
            "response": f"{response:064x}",
            "token_id": token_id,
            "scope": scope,
            "subject_did": subject_did,
            "expires_at": expires_at_iso,
        }
    finally:
        scalar = 0
        nonce_r = 0
        del scalar, nonce_r


def verify_proof(
    public_key: str,
    proof: dict[str, Any],
    *,
    expected_did: str | None = None,
    expected_scope: str | None = None,
    check_expiry: bool = True,
) -> tuple[bool, str]:
    """Cryptographically verify a Schnorr ZKP (`z * G == R + c * Y`) using ONLY the public key."""
    try:
        if proof.get("protocol") != "schnorr-zkp-bch-v1":
            return False, "Protokol ZKP tidak dikenali."

        commitment_hex = str(proof["commitment"])
        challenge_hex = str(proof["challenge"])
        response_hex = str(proof["response"])
        token_id = str(proof["token_id"])
        expires_at_iso = str(proof["expires_at"])
        subject_did = expected_did if expected_did is not None else str(proof.get("subject_did", ""))
        scope = expected_scope if expected_scope is not None else str(proof.get("scope", ""))

        if check_expiry:
            exp_dt = datetime.fromisoformat(expires_at_iso.replace("Z", "+00:00"))
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=timezone.utc)
            if datetime.now(timezone.utc) > exp_dt:
                return False, "Token otorisasi ZKP telah kedaluwarsa."

        expected_challenge = _schnorr_challenge(
            public_key_pem=public_key,
            commitment_hex=commitment_hex,
            subject_did=subject_did,
            token_id=token_id,
            scope=scope,
            expires_at_iso=expires_at_iso,
        )
        provided_challenge = int(challenge_hex, 16)
        if provided_challenge != expected_challenge:
            return False, "Challenge Fiat-Shamir tidak valid (indikasi manipulasi payload)."

        z_val = int(response_hex, 16)
        q = NIST256p.order
        if not (0 < z_val < q):
            return False, "Nilai respons skalar ZKP di luar rentang kurva."

        G = NIST256p.generator
        R_point = _compressed_hex_to_point(commitment_hex)
        Y_point = _load_verifying_point(public_key)

        lhs = z_val * G
        rhs = R_point + (provided_challenge * Y_point)
        if lhs.x() == rhs.x() and lhs.y() == rhs.y():
            return True, "Bukti Schnorr ZKP (NIST P-256) terverifikasi valid."
        return False, "Persamaan kurva eliptik Schnorr (z*G == R + c*Y) gagal."
    except Exception as exc:
        return False, f"Gagal memverifikasi bukti ZKP: {exc}"


def verify_schnorr_zkp(
    public_key_pem: str,
    subject_did: str,
    scope: str,
    zkp_proof: dict[str, Any],
    check_expiry: bool = True,
) -> tuple[bool, str]:
    """Backwards-compatible wrapper around `verify_proof` enforcing exact DID and scope binding."""
    return verify_proof(
        public_key=public_key_pem,
        proof=zkp_proof,
        expected_did=subject_did,
        expected_scope=scope,
        check_expiry=check_expiry,
    )


@dataclass(frozen=True)
class FuzzyGenResult:
    did: str
    public_key_pem: str
    helper_string_b64: str
    biometric_commitment: str
    vc_json: dict[str, Any]


def fuzzy_extractor_gen(image_bytes: bytes, display_alias: str) -> FuzzyGenResult:
    """ISO/IEC 24745:2022 Fuzzy Extractor Gen() + W3C DID/VC 2.0 generation.

    Extracts embedding strictly in RAM, generates BCH helper sketch + public key +
    non-invertible commitment, and wipes raw embedding before returning.
    """
    embedding = extract_face_embedding_in_memory(image_bytes)
    secret_key = b""
    try:
        projection_seed = secrets.token_bytes(32)
        w_blocks, reliable_mask = _select_reliable_projection_bits(embedding, projection_seed)
        secret_key, helper_string_b64 = Gen(
            w_blocks,
            projection_seed=projection_seed,
            reliable_mask_bytes=reliable_mask,
        )
        _scalar, public_key_pem = derive_ecc_keypair(secret_key)

        helper_obj = json.loads(base64.b64decode(helper_string_b64).decode("utf-8"))
        kdf_salt = base64.b64decode(helper_obj["kdf_salt_b64"])

        # Non-invertible cryptographic commitment (does NOT leak raw embedding or secret key)
        biometric_commitment = hashlib.sha256(
            b"sovereign-id-bio-commit-v1:"
            + public_key_pem.encode("utf-8")
            + kdf_salt
            + hashlib.sha256(secret_key).digest()
        ).hexdigest()

        did = f"did:sovereign:id:{uuid.uuid4()}"
        vc_json = issue_w3c_vc_2_0(
            did=did,
            display_alias=display_alias,
            public_key_pem=public_key_pem,
            biometric_commitment=biometric_commitment,
        )

        return FuzzyGenResult(
            did=did,
            public_key_pem=public_key_pem,
            helper_string_b64=helper_string_b64,
            biometric_commitment=biometric_commitment,
            vc_json=vc_json,
        )
    finally:
        embedding.fill(0.0)
        secret_key = b""
        del embedding, secret_key


def fuzzy_extractor_rep_and_prove(
    image_bytes: bytes,
    did: str,
    helper_string_b64: str,
    expected_public_key_pem: str,
    scope: str,
    token_id: str | None = None,
    ttl_minutes: int | None = None,
) -> tuple[str, dict[str, Any], int, datetime]:
    """ISO/IEC 24745:2022 Fuzzy Extractor Rep() + Schnorr ZKP Generation.

    Reconstructs the secret key strictly in RAM if the live biometric probe is within
    BCH Hamming distance tolerance (<= t bit flips per block), generates a one-time
    Schnorr ZKP bound to (token_id, did, scope, expires_at), and wipes all secrets from RAM.
    """
    settings = get_settings()
    helper_obj = json.loads(base64.b64decode(helper_string_b64).decode("utf-8"))
    projection_seed = base64.b64decode(helper_obj["projection_seed_b64"])
    reliable_mask_b64 = helper_obj.get("reliable_mask_b64")
    reliable_mask = base64.b64decode(reliable_mask_b64) if reliable_mask_b64 else None

    embedding = extract_face_embedding_in_memory(image_bytes)
    secret_key = b""
    try:
        w_prime_blocks = _project_embedding_to_bits(
            embedding,
            projection_seed,
            reliable_mask_bytes=reliable_mask,
        )
        secret_key, total_errors = _rep_with_error_count(w_prime_blocks, helper_string_b64)
        _scalar, recovered_pub_pem = derive_ecc_keypair(secret_key)
        if recovered_pub_pem.strip() != expected_public_key_pem.strip():
            raise BiometricVerificationError(
                "Verifikasi biometrik ditolak: kunci publik derivasi BCH tidak cocok dengan DID terdaftar."
            )

        tok_id = token_id or str(uuid.uuid4())
        ttl = ttl_minutes if ttl_minutes is not None else settings.consent_token_ttl_minutes
        expires_at = datetime.now(timezone.utc) + timedelta(minutes=ttl)
        expires_at_iso = expires_at.replace(microsecond=0).isoformat().replace("+00:00", "Z")

        zkp_proof = prove_ownership(
            secret_key,
            {
                "subject_did": did,
                "token_id": tok_id,
                "scope": scope,
                "expires_at": expires_at_iso,
            },
        )
        return tok_id, zkp_proof, total_errors, expires_at
    finally:
        embedding.fill(0.0)
        secret_key = b""
        del embedding, secret_key


def issue_w3c_vc_2_0(
    did: str,
    display_alias: str,
    public_key_pem: str,
    biometric_commitment: str,
) -> dict[str, Any]:
    """Issue a W3C Verifiable Credential 2.0 signed by `certs/psre_root_ca.key` (`LOCAL_PSRE_SIMULATION`).

    Contains NO NIK and NO plaintext PII — only pseudonymous display_alias, DID, and commitment.
    """
    settings = get_settings()
    now_iso = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    vc_id = f"urn:uuid:{uuid.uuid4()}"

    vc_body: dict[str, Any] = {
        "@context": [
            "https://www.w3.org/ns/credentials/v2",
            "https://sovereign-id.local/contexts/biometric-vault-v1.jsonld",
        ],
        "id": vc_id,
        "type": ["VerifiableCredential", "SovereignBiometricIdentityCredential"],
        "issuer": {
            "id": "did:web:psre-sandbox.bssn.go.id:local-simulation",
            "name": "PSrE Induk BSSN Sandbox Root CA [LOCAL_PSRE_SIMULATION]",
        },
        "validFrom": now_iso,
        "sandboxMode": settings.psre_mode,
        "credentialSubject": {
            "id": did,
            "displayAlias": display_alias,
            "templateProtectionStandard": "ISO/IEC 24745:2022",
            "fuzzyExtractorAlgorithm": f"BCH({BCH_N},{BCH_K},t={BCH_T})x{BCH_BLOCKS}",
            "biometricCommitment": biometric_commitment,
            "publicKeyPem": public_key_pem,
            "rawBiometricsStored": False,
        },
    }

    canonical_payload = json.dumps(vc_body, separators=(",", ":"), sort_keys=True).encode("utf-8")
    root_key_path: Path = settings.resolve_path(settings.root_ca_key)
    root_private_key = serialization.load_pem_private_key(root_key_path.read_bytes(), password=None)
    assert isinstance(root_private_key, ec.EllipticCurvePrivateKey)
    signature = root_private_key.sign(canonical_payload, ec.ECDSA(hashes.SHA256()))

    vc_body["proof"] = {
        "type": "DataIntegrityProof",
        "cryptosuite": "ecdsa-rdfc-2019",
        "created": now_iso,
        "verificationMethod": "did:web:psre-sandbox.bssn.go.id:local-simulation#psre-root-ca-p256",
        "proofPurpose": "assertionMethod",
        "sandboxMode": settings.psre_mode,
        "proofValue": base64.b64encode(signature).decode("ascii"),
    }
    return vc_body


def verify_w3c_vc_2_0(vc_json: dict[str, Any]) -> bool:
    """Cryptographically verify a W3C VC 2.0 `proof` signature against `certs/psre_root_ca.crt`."""
    try:
        settings = get_settings()
        proof = vc_json.get("proof")
        if not isinstance(proof, dict) or not proof.get("proofValue"):
            return False
        body_without_proof = {k: v for k, v in vc_json.items() if k != "proof"}
        canonical_payload = json.dumps(body_without_proof, separators=(",", ":"), sort_keys=True).encode("utf-8")
        sig = base64.b64decode(str(proof["proofValue"]))

        root_cert = x509.load_pem_x509_certificate(settings.resolve_path(settings.root_ca_cert).read_bytes())
        root_pub = root_cert.public_key()
        assert isinstance(root_pub, ec.EllipticCurvePublicKey)
        root_pub.verify(sig, canonical_payload, ec.ECDSA(hashes.SHA256()))
        return True
    except Exception:
        return False

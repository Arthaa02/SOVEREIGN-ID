"""Self-contained build-time sandbox initializer for Vercel Container deployments.

Executed during `docker build` (`Dockerfile.vercel`) so the container image ships with:
1. Local sandbox X.509 ES256 PKI chain in `/workspace/certs` (`LOCAL_PSRE_SIMULATION`,
   `LOCAL_TSA_SIMULATION`) — generated at build time so private keys never enter Git.
2. Pre-cached ML weights inside the image (`TrustMark Q` in site-packages &
   `FaceNet InceptionResnetV1 vggface2` in `TORCH_HOME`) + warmed `galois.BCH(255, 21)`.
3. The 4 official SOVEREIGN-ID test scenario JPEGs in `/workspace/samples` plus
   `samples/soft_binding_seed.json` for idempotent cloud PostgreSQL seeding at startup.
"""
from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent
REPO_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))


def _run_openssl(args: list[str], cwd: Path) -> None:
    res = subprocess.run(["openssl", *args], cwd=str(cwd), capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"openssl {' '.join(args)} failed:\n{res.stderr}")


def generate_sandbox_certs(certs_dir: Path) -> None:
    """Generate the LOCAL_PSRE_SIMULATION X.509 ES256 certificate chain via OpenSSL."""
    certs_dir.mkdir(parents=True, exist_ok=True)
    if (certs_dir / "psre_root_ca.crt").is_file() and (certs_dir / "psre_root_ca.key").is_file():
        print(f"[bootstrap] Reusing existing sandbox certs in {certs_dir}")
        return

    print(f"[bootstrap] Generating LOCAL_PSRE_SIMULATION X.509 chain in {certs_dir}...")
    _run_openssl(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "psre_root_ca_ec.key"], certs_dir)
    _run_openssl(["pkcs8", "-topk8", "-nocrypt", "-in", "psre_root_ca_ec.key", "-out", "psre_root_ca.key"], certs_dir)
    (certs_dir / "psre_root_ca_ec.key").unlink(missing_ok=True)

    root_cnf = certs_dir / "psre_root_ca.cnf"
    root_cnf.write_text(
        "[req]\n"
        "default_bits = 256\n"
        "prompt = no\n"
        "default_md = sha256\n"
        "distinguished_name = dn\n"
        "x509_extensions = v3_ca\n\n"
        "[dn]\n"
        "C = ID\n"
        "ST = DKI Jakarta\n"
        "L = Jakarta\n"
        "O = SOVEREIGN-ID LOCAL_PSRE_SIMULATION\n"
        "OU = PSrE Induk BSSN Sandbox Root CA\n"
        "CN = SOVEREIGN-ID PSrE Root CA [LOCAL_PSRE_SIMULATION]\n\n"
        "[v3_ca]\n"
        "subjectKeyIdentifier = hash\n"
        "authorityKeyIdentifier = keyid:always,issuer\n"
        "basicConstraints = critical, CA:TRUE, pathlen:1\n"
        "keyUsage = critical, digitalSignature, keyCertSign, cRLSign\n",
        encoding="utf-8",
    )
    _run_openssl(
        [
            "req", "-x509", "-new", "-nodes",
            "-key", "psre_root_ca.key",
            "-sha256", "-days", "1825",
            "-config", "psre_root_ca.cnf",
            "-out", "psre_root_ca.crt",
        ],
        certs_dir,
    )

    leaves = [
        ("trusted_camera", "TrustedCaptureDevice", "Trusted Organic Camera 01 [LOCAL_PSRE_SIMULATION]", "emailProtection"),
        ("ai_provider", "GenerativeAIProvider", "SovereignAI Provider v1.0 [LOCAL_PSRE_SIMULATION]", "emailProtection"),
        ("local_tsa", "LocalTimestampAuthority", "Sovereign Local TSA [LOCAL_TSA_SIMULATION]", "critical,timeStamping"),
    ]
    for name, ou, cn, eku in leaves:
        _run_openssl(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", f"{name}_ec.key"], certs_dir)
        _run_openssl(["pkcs8", "-topk8", "-nocrypt", "-in", f"{name}_ec.key", "-out", f"{name}.key"], certs_dir)
        (certs_dir / f"{name}_ec.key").unlink(missing_ok=True)

        leaf_cnf = certs_dir / f"{name}.cnf"
        leaf_cnf.write_text(
            "[req]\n"
            "prompt = no\n"
            "default_md = sha256\n"
            "distinguished_name = dn\n\n"
            "[dn]\n"
            "C = ID\n"
            "ST = DKI Jakarta\n"
            "L = Jakarta\n"
            "O = SOVEREIGN-ID LOCAL_PSRE_SIMULATION\n"
            f"OU = {ou}\n"
            f"CN = {cn}\n\n"
            "[v3_ext]\n"
            "subjectKeyIdentifier = hash\n"
            "authorityKeyIdentifier = keyid,issuer\n"
            "basicConstraints = critical, CA:FALSE\n"
            "keyUsage = critical, digitalSignature\n"
            f"extendedKeyUsage = {eku}\n",
            encoding="utf-8",
        )
        _run_openssl(["req", "-new", "-key", f"{name}.key", "-config", f"{name}.cnf", "-out", f"{name}.csr"], certs_dir)
        _run_openssl(
            [
                "x509", "-req", "-in", f"{name}.csr",
                "-CA", "psre_root_ca.crt", "-CAkey", "psre_root_ca.key", "-CAcreateserial",
                "-out", f"{name}.crt", "-days", "730", "-sha256",
                "-extfile", f"{name}.cnf", "-extensions", "v3_ext",
            ],
            certs_dir,
        )
        chain_bytes = (certs_dir / f"{name}.crt").read_bytes() + (certs_dir / "psre_root_ca.crt").read_bytes()
        (certs_dir / f"{name}_chain.pem").write_bytes(chain_bytes)
        (certs_dir / f"{name}.csr").unlink(missing_ok=True)
        leaf_cnf.unlink(missing_ok=True)

    root_cnf.unlink(missing_ok=True)
    _run_openssl(["verify", "-CAfile", "psre_root_ca.crt", "trusted_camera.crt", "ai_provider.crt", "local_tsa.crt"], certs_dir)
    print("[bootstrap] X.509 certificate chains verified successfully.")


def _generate_1f_texture(size: int, seed: int, scale: float = 16.0):
    import numpy as np

    rng = np.random.default_rng(seed)
    white = rng.standard_normal((size, size))
    f = np.fft.fft2(white)
    fy = np.fft.fftfreq(size)[:, None]
    fx = np.fft.fftfreq(size)[None, :]
    freq = np.sqrt(fx**2 + fy**2)
    freq[0, 0] = 1.0
    pink = np.real(np.fft.ifft2(f / (freq**1.25)))
    pink = (pink - pink.mean()) / (pink.std() + 1e-6)
    return pink * scale


def _add_bayer_sensor_grain(rgb, seed: int, sigma: float = 4.2):
    import numpy as np

    rng = np.random.default_rng(seed)
    h, w, _ = rgb.shape
    shared_luma = rng.normal(0.0, sigma, (h, w, 1))
    chroma_jitter = rng.normal(0.0, sigma * 0.28, (h, w, 3))
    noisy = rgb.astype(np.float32) + shared_luma + chroma_jitter
    return np.clip(noisy, 0, 255).astype(np.uint8)


def _render_natural_portrait(
    seed: int,
    bg_top: tuple[int, int, int],
    bg_bot: tuple[int, int, int],
    skin_rgb: tuple[int, int, int],
    shirt_rgb: tuple[int, int, int],
    hair_rgb: tuple[int, int, int],
    synthetic_artifacts: bool = False,
) -> bytes:
    import cv2
    import numpy as np
    from PIL import Image, ImageDraw, ImageFilter

    size = 512
    t = np.linspace(0.0, 1.0, size, dtype=np.float32)[:, None, None]
    top_arr = np.array(bg_top, dtype=np.float32)[None, None, :]
    bot_arr = np.array(bg_bot, dtype=np.float32)[None, None, :]
    canvas = top_arr * (1.0 - t) + bot_arr * t

    tex = _generate_1f_texture(size, seed=seed, scale=14.0)
    canvas = np.clip(canvas + tex[:, :, None], 0, 255).astype(np.uint8)

    img = Image.fromarray(canvas, mode="RGB")
    draw = ImageDraw.Draw(img)

    draw.ellipse((86, 355, 426, 560), fill=shirt_rgb)
    neck_rgb = tuple(max(0, c - 18) for c in skin_rgb)
    draw.rectangle((216, 310, 296, 390), fill=neck_rgb)
    draw.ellipse((134, 68, 378, 316), fill=hair_rgb)
    draw.ellipse((142, 198, 178, 260), fill=neck_rgb)
    draw.ellipse((334, 198, 370, 260), fill=neck_rgb)
    draw.ellipse((158, 108, 354, 344), fill=skin_rgb)
    draw.pieslice((144, 72, 368, 224), start=185, end=355, fill=hair_rgb)
    cheek_rgb = (min(255, skin_rgb[0] + 8), max(0, skin_rgb[1] - 12), max(0, skin_rgb[2] - 12))
    draw.ellipse((178, 232, 224, 268), fill=cheek_rgb)
    draw.ellipse((288, 232, 334, 268), fill=cheek_rgb)
    draw.ellipse((194, 196, 236, 218), fill=(246, 246, 244))
    draw.ellipse((276, 196, 318, 218), fill=(246, 246, 244))
    draw.ellipse((207, 199, 225, 217), fill=(42, 30, 24))
    draw.ellipse((289, 199, 307, 217), fill=(42, 30, 24))
    draw.ellipse((211, 202, 216, 207), fill=(255, 255, 255))
    draw.ellipse((293, 202, 298, 207), fill=(255, 255, 255))
    draw.arc((188, 176, 242, 200), start=195, end=345, fill=hair_rgb, width=5)
    draw.arc((270, 176, 324, 200), start=195, end=345, fill=hair_rgb, width=5)
    nose_rgb = tuple(max(0, c - 26) for c in skin_rgb)
    draw.polygon([(256, 208), (242, 256), (270, 256)], fill=nose_rgb)
    draw.arc((218, 264, 294, 302), start=12, end=168, fill=(168, 76, 76), width=5)

    img = img.filter(ImageFilter.GaussianBlur(radius=1.1))
    arr = np.asarray(img, dtype=np.float32)
    micro_tex = _generate_1f_texture(size, seed=seed + 50, scale=7.5)
    arr = np.clip(arr + micro_tex[:, :, None], 0, 255).astype(np.uint8)

    if synthetic_artifacts:
        arr_f = arr.astype(np.float32)
        y_grid, x_grid = np.mgrid[0:size, 0:size]
        gan_grid = 2.8 * (np.sin(2 * np.pi * x_grid / 8.0) * np.sin(2 * np.pi * y_grid / 8.0))
        face_smoothed = cv2.GaussianBlur(arr_f, (5, 5), 1.4)
        arr_f[110:345, 160:355] = 0.65 * face_smoothed[110:345, 160:355] + 0.35 * arr_f[110:345, 160:355]
        arr_f[:, :, 0] += gan_grid
        arr_f[:, :, 2] -= gan_grid * 0.7
        arr = np.clip(arr_f, 0, 255).astype(np.uint8)
    else:
        arr = _add_bayer_sensor_grain(arr, seed=seed + 100, sigma=4.0)

    buf = io.BytesIO()
    Image.fromarray(arr, mode="RGB").save(buf, format="JPEG", quality=92, subsampling=0)
    return buf.getvalue()


def warm_models_and_generate_samples(samples_dir: Path) -> None:
    """Pre-download TrustMark Q + FaceNet weights and build the 4 verified samples + seed JSON."""
    tmp_db = Path(tempfile.gettempdir()) / "sovereign_build_seed.db"
    tmp_db.unlink(missing_ok=True)
    os.environ["DATABASE_URL"] = f"sqlite:///{tmp_db.as_posix()}"

    import numpy as np
    from PIL import Image
    from sqlalchemy import select

    from app.db.database import SessionLocal, init_db
    from app.db.models import SoftBindingRegistry
    from app.modules.c2pa_service import sign_ai_dual_binding, sign_organic
    from app.modules.forensics import (
        _get_swinv2_session,
        analyze_signal_forensics,
        ensure_forensics_onnx_model,
    )
    from app.modules.vault_zkp import _get_bch, _get_face_models, get_face_extractor_status
    from app.modules.watermark import get_watermark_adapter

    print("[bootstrap] Pre-caching SwinV2 ONNX AI detector weights...")
    onnx_path = ensure_forensics_onnx_model()
    ort_sess = _get_swinv2_session()
    if ort_sess is None:
        raise RuntimeError(f"Failed to initialize ONNX Runtime session for {onnx_path}")
    print(f"[bootstrap] SwinV2 ONNX AI detector verified ({onnx_path.stat().st_size:,} bytes).")

    print("[bootstrap] Pre-warming TrustMark Q neural watermark weights...")
    get_watermark_adapter()._get_engine()

    print("[bootstrap] Pre-warming FaceNet VGGFace2 & Galois BCH(255,21)...")
    _get_bch()
    _get_face_models()
    print(f"[bootstrap] Face extractor ready: {get_face_extractor_status()}")

    samples_dir.mkdir(parents=True, exist_ok=True)
    init_db()

    print(f"[bootstrap] Generating 4 mandatory sample images in {samples_dir}...")
    raw_01 = _render_natural_portrait(
        seed=1001,
        bg_top=(198, 214, 228),
        bg_bot=(142, 162, 178),
        skin_rgb=(218, 174, 140),
        shirt_rgb=(36, 74, 114),
        hair_rgb=(30, 24, 20),
        synthetic_artifacts=False,
    )
    signed_01, meta_01 = sign_organic(raw_01, filename="01_organic_signed.jpg")
    (samples_dir / "01_organic_signed.jpg").write_bytes(signed_01)
    f01 = analyze_signal_forensics(signed_01)
    print(f"  [01] {len(signed_01):,} B | manifest={meta_01['manifest_id']} | Path2={f01.forensic_fake_score:.4f}")

    raw_02 = _render_natural_portrait(
        seed=2002,
        bg_top=(216, 206, 188),
        bg_bot=(166, 152, 134),
        skin_rgb=(206, 162, 128),
        shirt_rgb=(66, 94, 76),
        hair_rgb=(44, 34, 26),
        synthetic_artifacts=False,
    )
    buf_02 = io.BytesIO()
    Image.open(io.BytesIO(raw_02)).convert("RGB").save(buf_02, format="JPEG", quality=88)
    bytes_02 = buf_02.getvalue()
    (samples_dir / "02_legacy_unverified.jpg").write_bytes(bytes_02)
    f02 = analyze_signal_forensics(bytes_02)
    print(f"  [02] {len(bytes_02):,} B | plain legacy | Path2={f02.forensic_fake_score:.4f}")

    raw_03 = _render_natural_portrait(
        seed=3003,
        bg_top=(182, 188, 214),
        bg_bot=(116, 122, 152),
        skin_rgb=(224, 184, 152),
        shirt_rgb=(112, 42, 56),
        hair_rgb=(24, 20, 26),
        synthetic_artifacts=True,
    )
    with SessionLocal() as db:
        signed_03, meta_03 = sign_ai_dual_binding(
            image_bytes=raw_03,
            filename="03_deepfake_unauth.jpg",
            db=db,
            consent_token_id=None,
            embed_watermark=True,
        )
        rows = db.execute(select(SoftBindingRegistry)).scalars().all()
        seed_records = [
            {
                "manifest_id": r.manifest_id,
                "alg": r.alg,
                "watermark_value": r.watermark_value,
                "content_sha256": r.content_sha256,
                "perceptual_hash": r.perceptual_hash,
                "manifest_json": r.manifest_json,
            }
            for r in rows
        ]

    (samples_dir / "03_deepfake_unauth.jpg").write_bytes(signed_03)
    (samples_dir / "soft_binding_seed.json").write_text(
        json.dumps(seed_records, indent=2),
        encoding="utf-8",
    )
    f03 = analyze_signal_forensics(signed_03)
    print(f"  [03] {len(signed_03):,} B | manifest={meta_03['manifest_id']} | Path2={f03.forensic_fake_score:.4f}")

    img_03 = Image.open(io.BytesIO(signed_03)).convert("RGB")
    clean_img_04 = Image.fromarray(np.asarray(img_03, dtype=np.uint8), mode="RGB")
    buf_04 = io.BytesIO()
    clean_img_04.save(buf_04, format="JPEG", quality=75)
    bytes_04 = buf_04.getvalue()
    (samples_dir / "04_deepfake_stripped.jpg").write_bytes(bytes_04)
    f04 = analyze_signal_forensics(bytes_04)
    print(f"  [04] {len(bytes_04):,} B | EXIF/JUMBF stripped Q=75 | Path2={f04.forensic_fake_score:.4f}")

    tmp_db.unlink(missing_ok=True)
    print("[bootstrap] Build-time initialization complete (ephemeral build DB removed).")


def main() -> None:
    certs_dir = REPO_ROOT / "certs"
    samples_dir = REPO_ROOT / "samples"
    generate_sandbox_certs(certs_dir)
    warm_models_and_generate_samples(samples_dir)


if __name__ == "__main__":
    main()

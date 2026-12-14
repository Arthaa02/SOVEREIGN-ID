"""Generate the 4 mandatory SOVEREIGN-ID test scenario images in `samples/`.

1. `01_organic_signed.jpg`   -> Trusted device C2PA signed (expected: GREEN)
2. `02_legacy_unverified.jpg` -> Plain legacy photo without C2PA/watermark (expected: YELLOW)
3. `03_deepfake_unauth.jpg`   -> AI Dual-Binding C2PA + TrustMark without ZKP consent (expected: RED)
4. `04_deepfake_stripped.jpg` -> Copy of 03 with ALL EXIF/JUMBF stripped & JPEG Q=75 (expected: RED via Soft-Binding)

Also registers the `03_deepfake_unauth.jpg` TrustMark manifest in the local database's
`soft_binding_registry` so live PSE uploads of `04_deepfake_stripped.jpg` recover it cleanly.
"""
from __future__ import annotations

import io
import json
import sys
from pathlib import Path

import cv2
import numpy as np
from PIL import Image, ImageDraw, ImageFilter
from sqlalchemy import select

REPO_ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.db.database import SessionLocal, init_db
from app.db.models import SoftBindingRegistry
from app.modules.c2pa_service import sign_ai_dual_binding, sign_organic
from app.modules.forensics import analyze_signal_forensics


def _generate_1f_texture(size: int, seed: int, scale: float = 16.0) -> np.ndarray:
    """Generate smooth natural 1/f^2 pink-noise multi-octave texture resembling organic camera scenes."""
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


def _add_bayer_sensor_grain(rgb: np.ndarray, seed: int, sigma: float = 4.2) -> np.ndarray:
    """Add realistic correlated camera sensor noise (luminance-correlated across RGB channels like Bayer CFA)."""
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
    """Render a high-detail 512x512 portrait scene (natural camera grain OR mild synthetic cues)."""
    size = 512
    # Vertical gradient backdrop + natural 1/f organic foliage/wall texture
    t = np.linspace(0.0, 1.0, size, dtype=np.float32)[:, None, None]
    top_arr = np.array(bg_top, dtype=np.float32)[None, None, :]
    bot_arr = np.array(bg_bot, dtype=np.float32)[None, None, :]
    canvas = top_arr * (1.0 - t) + bot_arr * t

    tex = _generate_1f_texture(size, seed=seed, scale=14.0)
    canvas = np.clip(canvas + tex[:, :, None], 0, 255).astype(np.uint8)

    img = Image.fromarray(canvas, mode="RGB")
    draw = ImageDraw.Draw(img)

    # Shoulders / attire
    draw.ellipse((86, 355, 426, 560), fill=shirt_rgb)
    # Neck
    neck_rgb = tuple(max(0, c - 18) for c in skin_rgb)
    draw.rectangle((216, 310, 296, 390), fill=neck_rgb)
    # Hair back
    draw.ellipse((134, 68, 378, 316), fill=hair_rgb)
    # Ears
    draw.ellipse((142, 198, 178, 260), fill=neck_rgb)
    draw.ellipse((334, 198, 370, 260), fill=neck_rgb)
    # Face oval
    draw.ellipse((158, 108, 354, 344), fill=skin_rgb)
    # Hair bangs
    draw.pieslice((144, 72, 368, 224), start=185, end=355, fill=hair_rgb)
    # Soft cheek shading
    cheek_rgb = (min(255, skin_rgb[0] + 8), max(0, skin_rgb[1] - 12), max(0, skin_rgb[2] - 12))
    draw.ellipse((178, 232, 224, 268), fill=cheek_rgb)
    draw.ellipse((288, 232, 334, 268), fill=cheek_rgb)
    # Eyes
    draw.ellipse((194, 196, 236, 218), fill=(246, 246, 244))
    draw.ellipse((276, 196, 318, 218), fill=(246, 246, 244))
    draw.ellipse((207, 199, 225, 217), fill=(42, 30, 24))
    draw.ellipse((289, 199, 307, 217), fill=(42, 30, 24))
    draw.ellipse((211, 202, 216, 207), fill=(255, 255, 255))
    draw.ellipse((293, 202, 298, 207), fill=(255, 255, 255))
    # Eyebrows
    draw.arc((188, 176, 242, 200), start=195, end=345, fill=hair_rgb, width=5)
    draw.arc((270, 176, 324, 200), start=195, end=345, fill=hair_rgb, width=5)
    # Nose
    nose_rgb = tuple(max(0, c - 26) for c in skin_rgb)
    draw.polygon([(256, 208), (242, 256), (270, 256)], fill=nose_rgb)
    # Smile / lips
    draw.arc((218, 264, 294, 302), start=12, end=168, fill=(168, 76, 76), width=5)

    # Soft optical lens anti-aliasing
    img = img.filter(ImageFilter.GaussianBlur(radius=1.1))
    arr = np.asarray(img, dtype=np.float32)

    # Blend subtle organic surface detail across the entire frame (natural skin/fabric micro-texture)
    micro_tex = _generate_1f_texture(size, seed=seed + 50, scale=7.5)
    arr = np.clip(arr + micro_tex[:, :, None], 0, 255).astype(np.uint8)

    if synthetic_artifacts:
        # Simulate mild generative face-swap/diffusion characteristics:
        # slight over-smoothing in center face + faint transposed-conv frequency ripple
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


def generate_all_samples() -> None:
    samples_dir = REPO_ROOT / "samples"
    samples_dir.mkdir(parents=True, exist_ok=True)
    init_db()

    print("[SOVEREIGN-ID] Generating 4 mandatory test scenario images in samples/...")

    # 1. 01_organic_signed.jpg -> GREEN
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
    print(f"  [01] 01_organic_signed.jpg   ({len(signed_01):,} B) | manifest={meta_01['manifest_id']} | Path2 score={f01.forensic_fake_score:.4f}")

    # 2. 02_legacy_unverified.jpg -> YELLOW
    raw_02 = _render_natural_portrait(
        seed=2002,
        bg_top=(216, 206, 188),
        bg_bot=(166, 152, 134),
        skin_rgb=(206, 162, 128),
        shirt_rgb=(66, 94, 76),
        hair_rgb=(44, 34, 26),
        synthetic_artifacts=False,
    )
    # Plain JPEG Q=88, zero C2PA, zero TrustMark
    buf_02 = io.BytesIO()
    Image.open(io.BytesIO(raw_02)).convert("RGB").save(buf_02, format="JPEG", quality=88)
    bytes_02 = buf_02.getvalue()
    (samples_dir / "02_legacy_unverified.jpg").write_bytes(bytes_02)
    f02 = analyze_signal_forensics(bytes_02)
    print(f"  [02] 02_legacy_unverified.jpg ({len(bytes_02):,} B) | no C2PA / no WM | Path2 score={f02.forensic_fake_score:.4f}")

    # 3. 03_deepfake_unauth.jpg -> RED (C2PA AI + TrustMark, NO ZKP consent token)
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
        reg_row = db.execute(
            select(SoftBindingRegistry).where(SoftBindingRegistry.manifest_id == meta_03["manifest_id"])
        ).scalar_one_or_none()
        if reg_row is not None:
            seed_payload = [
                {
                    "manifest_id": reg_row.manifest_id,
                    "alg": reg_row.alg,
                    "watermark_value": reg_row.watermark_value,
                    "content_sha256": reg_row.content_sha256,
                    "perceptual_hash": reg_row.perceptual_hash,
                    "manifest_json": reg_row.manifest_json,
                }
            ]
            (samples_dir / "soft_binding_seed.json").write_text(
                json.dumps(seed_payload, indent=2),
                encoding="utf-8",
            )
    (samples_dir / "03_deepfake_unauth.jpg").write_bytes(signed_03)
    f03 = analyze_signal_forensics(signed_03)
    print(
        f"  [03] 03_deepfake_unauth.jpg  ({len(signed_03):,} B) | manifest={meta_03['manifest_id']} | "
        f"wm={meta_03['watermark_alg']} | Path2 score={f03.forensic_fake_score:.4f}"
    )

    # 4. 04_deepfake_stripped.jpg -> Strip ALL EXIF/JUMBF metadata from 03 & recompress JPEG Q=75
    img_03 = Image.open(io.BytesIO(signed_03)).convert("RGB")
    clean_img_04 = Image.fromarray(np.asarray(img_03, dtype=np.uint8), mode="RGB")
    buf_04 = io.BytesIO()
    clean_img_04.save(buf_04, format="JPEG", quality=75)
    bytes_04 = buf_04.getvalue()
    (samples_dir / "04_deepfake_stripped.jpg").write_bytes(bytes_04)
    f04 = analyze_signal_forensics(bytes_04)
    print(f"  [04] 04_deepfake_stripped.jpg ({len(bytes_04):,} B) | EXIF/JUMBF stripped Q=75 | Path2 score={f04.forensic_fake_score:.4f}")
    print("[SOVEREIGN-ID] All 4 sample scenarios generated and Soft-Binding registry updated.")


if __name__ == "__main__":
    generate_all_samples()

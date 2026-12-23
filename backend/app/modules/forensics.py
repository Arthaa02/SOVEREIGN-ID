"""Path 2: Independent Signal & Neural Forensics Engine (SwinV2 ONNX + FFT, DCT, SRM, Noise & ELA).

Strictly obeys Antigravity Coding Rules:
- Rule 2: ZERO filename inspection or hardcoded logic; scores are computed solely from pixel/signal data.
- Rule 4: Completely independent of Path 1 (C2PA / Soft-Binding); never receives Path 1 state.
"""
from __future__ import annotations

import io
import logging
import os
import threading
import time
from pathlib import Path
from typing import Any

import cv2
import httpx
import numpy as np
import torch
import torch.nn.functional as F
from PIL import Image

from app.config import BACKEND_DIR, get_settings
from app.schemas.contracts import Path2ForensicsEvidence

logger = logging.getLogger(__name__)

# Pretrained SwinV2 AI-vs-Real visual classifier (Apache-2.0, UINT8 quantized ONNX)
SWINV2_ONNX_URL = (
    "https://huggingface.co/SoldadoXara/ai-image-detector-deploy-ONNX/resolve/main/onnx/model_uint8.onnx"
)
SWINV2_FILENAME = "swinv2_ai_detector_u8.onnx"
SWINV2_MIN_BYTES = 185_000_000
SWINV2_LOGIT_TEMPERATURE = 2.15

_IMAGENET_MEAN = np.array([0.485, 0.456, 0.406], dtype=np.float32).reshape(3, 1, 1)
_IMAGENET_STD = np.array([0.229, 0.224, 0.225], dtype=np.float32).reshape(3, 1, 1)

_ORT_LOCK = threading.Lock()
_ORT_SESSION: Any = None
_ORT_INIT_ATTEMPTED = False


def resolve_forensics_onnx_path() -> Path:
    """Resolve local or container path for the pretrained SwinV2 ONNX weights."""
    env_override = os.getenv("FORENSICS_ONNX_MODEL_PATH", "").strip()
    if env_override:
        return Path(env_override)
    settings_path = get_settings().forensics_onnx_model_path.strip()
    if settings_path:
        return Path(settings_path)
    container_opt = Path("/opt/forensics_models") / SWINV2_FILENAME
    if container_opt.is_file() or Path("/opt/forensics_models").is_dir():
        return container_opt
    return BACKEND_DIR / ".model_cache" / SWINV2_FILENAME


def ensure_forensics_onnx_model(target_path: Path | None = None, chunk_mb: int = 16) -> Path:
    """Ensure the SwinV2 ONNX model exists on disk, downloading via resumable HTTP Range chunks if missing."""
    dest = target_path or resolve_forensics_onnx_path()
    if dest.is_file() and dest.stat().st_size >= SWINV2_MIN_BYTES:
        return dest

    dest.parent.mkdir(parents=True, exist_ok=True)
    part_path = dest.with_suffix(".onnx.part")
    chunk_size = chunk_mb * 1024 * 1024

    logger.info("Downloading SwinV2 ONNX AI detector weights to %s ...", dest)
    with httpx.Client(follow_redirects=True, timeout=45.0) as client:
        probe = client.get(SWINV2_ONNX_URL, headers={"Range": "bytes=0-0"})
        content_range = probe.headers.get("content-range", "")
        if probe.status_code == 206 and "/" in content_range:
            total = int(content_range.split("/")[-1])
            final_url = str(probe.url)
            pos = part_path.stat().st_size if part_path.is_file() else 0
            if pos > total:
                pos = 0
            mode = "ab" if pos > 0 else "wb"
            with open(part_path, mode) as fh:
                while pos < total:
                    end = min(pos + chunk_size - 1, total - 1)
                    resp = client.get(final_url, headers={"Range": f"bytes={pos}-{end}"})
                    resp.raise_for_status()
                    fh.write(resp.content)
                    fh.flush()
                    pos += len(resp.content)
        else:
            with client.stream("GET", SWINV2_ONNX_URL) as resp:
                resp.raise_for_status()
                with open(part_path, "wb") as fh:
                    for chunk in resp.iter_bytes(chunk_size=1024 * 1024):
                        fh.write(chunk)

    if not part_path.is_file() or part_path.stat().st_size < SWINV2_MIN_BYTES:
        raise RuntimeError(f"Downloaded SwinV2 ONNX file incomplete at {part_path}")

    part_path.replace(dest)
    logger.info("SwinV2 ONNX AI detector ready (%d bytes) at %s", dest.stat().st_size, dest)
    return dest


def _get_swinv2_session() -> Any:
    """Thread-safe lazy loader for the ONNX Runtime CPU InferenceSession."""
    global _ORT_SESSION, _ORT_INIT_ATTEMPTED
    if _ORT_INIT_ATTEMPTED:
        return _ORT_SESSION

    with _ORT_LOCK:
        if _ORT_INIT_ATTEMPTED:
            return _ORT_SESSION
        _ORT_INIT_ATTEMPTED = True
        try:
            import onnxruntime as ort

            model_path = resolve_forensics_onnx_path()
            if not (model_path.is_file() and model_path.stat().st_size >= SWINV2_MIN_BYTES):
                if os.getenv("FORENSICS_AUTO_DOWNLOAD", "1").strip() == "0":
                    logger.warning("SwinV2 ONNX model not found at %s (auto-download disabled).", model_path)
                    return None
                model_path = ensure_forensics_onnx_model(model_path)

            opts = ort.SessionOptions()
            opts.intra_op_num_threads = max(1, int(os.getenv("ORT_INTRA_OP_THREADS", "2")))
            opts.inter_op_num_threads = 1
            opts.enable_cpu_mem_arena = False
            opts.enable_mem_pattern = False
            # Keep UINT8 weights compact in RAM (avoids +866 MB constant-folding PeakRSS spike on 2 GB containers)
            opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_DISABLE_ALL
            _ORT_SESSION = ort.InferenceSession(
                str(model_path),
                sess_options=opts,
                providers=["CPUExecutionProvider"],
            )
            logger.info("Loaded SwinV2 ONNX forensic classifier from %s", model_path)
        except Exception as exc:
            logger.warning("Falling back to signal-only Path 2 forensics (SwinV2 ONNX unavailable: %s)", exc)
            _ORT_SESSION = None
        return _ORT_SESSION


def _compute_swinv2_ai_probability(pil_image: Image.Image) -> tuple[float | None, float | None]:
    """Evaluate pretrained SwinV2 AI-vs-Real probability using JPEG-normalized dual-view inference.

    Why JPEG Q=68 normalization + Dual-View (Full + 60% Center Crop) + Temperature T=2.15:
    - Defeats lossless-PNG format bias so uncompressed/PNG real camera photos never false-trigger RED.
    - Dual-view preserves fine diffusion grain on 1024px+ images even after WhatsApp Q=65 recompression.
    - Logit temperature T=2.15 calibrates decision confidence so RED (>=0.75) fires only on high-certainty
      generative AI signatures while keeping ambiguous natural portraits safely in YELLOW (<0.75).
    """
    session = _get_swinv2_session()
    if session is None:
        return None, None

    norm = pil_image.convert("RGB")
    if max(norm.size) > 1080:
        norm = norm.copy()
        norm.thumbnail((1080, 1080), Image.Resampling.LANCZOS)

    buf = io.BytesIO()
    norm.save(buf, format="JPEG", quality=68, subsampling=2)
    buf.seek(0)
    norm_jpg = Image.open(buf).convert("RGB")

    im_full = norm_jpg.resize((256, 256), Image.Resampling.BICUBIC)
    view_full = (
        ((np.asarray(im_full, dtype=np.float32) / 255.0).transpose(2, 0, 1) - _IMAGENET_MEAN) / _IMAGENET_STD
    )[None, :, :, :]

    input_name = session.get_inputs()[0].name
    logits_full = np.asarray(session.run(None, {input_name: view_full})[0][0], dtype=np.float64)

    def _probs_from_logits(vec: np.ndarray) -> tuple[float, float]:
        r_exp = np.exp(vec - np.max(vec))
        raw_p = float((r_exp / np.sum(r_exp))[0])
        c_vec = vec / SWINV2_LOGIT_TEMPERATURE
        c_exp = np.exp(c_vec - np.max(c_vec))
        cal_p = float((c_exp / np.sum(c_exp))[0])
        return cal_p, raw_p

    cal_full, raw_full = _probs_from_logits(logits_full)

    w, h = norm_jpg.size
    if w >= 384 and h >= 384 and raw_full < 0.990:
        cw, ch = int(w * 0.60), int(h * 0.60)
        cx, cy = (w - cw) // 2, (h - ch) // 2
        im_crop = norm_jpg.crop((cx, cy, cx + cw, cy + ch)).resize((256, 256), Image.Resampling.BICUBIC)
        view_crop = (
            ((np.asarray(im_crop, dtype=np.float32) / 255.0).transpose(2, 0, 1) - _IMAGENET_MEAN) / _IMAGENET_STD
        )[None, :, :, :]
        logits_crop = np.asarray(session.run(None, {input_name: view_crop})[0][0], dtype=np.float64)
        cal_crop, raw_crop = _probs_from_logits(logits_crop)
        raw_combined = 0.85 * max(raw_full, raw_crop) + 0.15 * min(raw_full, raw_crop)
        cal_combined = 0.85 * max(cal_full, cal_crop) + 0.15 * min(cal_full, cal_crop)
    else:
        raw_combined = raw_full
        cal_combined = cal_full

    return _clamp01(cal_combined), _clamp01(raw_combined)


# Classic Steganalysis Rich Model (SRM) 3x5x5 high-pass residual kernels used in image forensics
def _build_srm_kernels() -> torch.Tensor:
    k1 = np.array(
        [
            [0, 0, 0, 0, 0],
            [0, -1, 2, -1, 0],
            [0, 2, -4, 2, 0],
            [0, -1, 2, -1, 0],
            [0, 0, 0, 0, 0],
        ],
        dtype=np.float32,
    ) / 4.0
    k2 = np.array(
        [
            [-1, 2, -2, 2, -1],
            [2, -6, 8, -6, 2],
            [-2, 8, -12, 8, -2],
            [2, -6, 8, -6, 2],
            [-1, 2, -2, 2, -1],
        ],
        dtype=np.float32,
    ) / 12.0
    k3 = np.array(
        [
            [0, 0, 0, 0, 0],
            [0, 0, 0, 0, 0],
            [0, 1, -2, 1, 0],
            [0, 0, 0, 0, 0],
            [0, 0, 0, 0, 0],
        ],
        dtype=np.float32,
    ) / 2.0
    kernels = np.stack([k1, k2, k3], axis=0)  # (3, 5, 5)
    return torch.from_numpy(kernels).unsqueeze(1)


_SRM_KERNELS = _build_srm_kernels()


def _clamp01(value: float) -> float:
    return float(max(0.0, min(1.0, value)))


def _compute_fft_spectral_metrics(gray: np.ndarray) -> tuple[float, dict[str, float], list[str]]:
    """Analyze 2D FFT radial power spectrum for GAN/Diffusion periodic peaks & unnatural roll-off."""
    notes: list[str] = []
    resized = cv2.resize(gray, (512, 512), interpolation=cv2.INTER_AREA).astype(np.float32)
    resized = resized - np.mean(resized)
    window = np.outer(np.hanning(512), np.hanning(512)).astype(np.float32)
    f_shift = np.fft.fftshift(np.fft.fft2(resized * window))
    mag = np.log1p(np.abs(f_shift) ** 2)

    h, w = mag.shape
    cy, cx = h // 2, w // 2
    y_idx, x_idx = np.ogrid[:h, :w]
    radii = np.sqrt((x_idx - cx) ** 2 + (y_idx - cy) ** 2).astype(np.int32)
    max_r = min(cx, cy)

    radial_sum = np.bincount(radii.ravel(), weights=mag.ravel(), minlength=max_r + 1)
    radial_cnt = np.bincount(radii.ravel(), minlength=max_r + 1)
    radial_profile = radial_sum[:max_r] / np.maximum(radial_cnt[:max_r], 1)

    low_band = float(np.mean(radial_profile[4:32]))
    mid_band = float(np.mean(radial_profile[32:128]))
    high_band = float(np.mean(radial_profile[128:max_r]))

    mid_high = radial_profile[20 : max_r - 4]
    kernel = np.ones(9, dtype=np.float64) / 9.0
    smooth = np.convolve(mid_high, kernel, mode="same")
    residual_spikes = mid_high[4:-4] - smooth[4:-4]
    spike_std = float(np.std(residual_spikes)) + 1e-6
    max_spike_z = float(np.max(residual_spikes) / spike_std) if residual_spikes.size > 0 else 0.0
    prominent_peaks = int(np.sum(residual_spikes > max(0.35, 3.0 * spike_std)))

    ring_mask = (radii >= 24) & (radii <= 215)
    ring_vals = mag[ring_mask]
    ring_p999 = float(np.percentile(ring_vals, 99.9))
    ring_max = float(np.max(ring_vals))
    ring_med = float(np.median(ring_vals))
    peak_to_median = ring_p999 - ring_med
    max_to_median = ring_max - ring_med

    rolloff_ratio = (low_band - high_band) / max(low_band, 1e-5)

    spike_score = _clamp01((max_spike_z - 2.5) / 3.2)
    grid_score = _clamp01((peak_to_median - 4.8) / 4.2)
    narrow_peak_score = _clamp01((max_to_median - 8.0) / 7.5)
    peaks_bonus = _clamp01(prominent_peaks / 6.0)
    flat_spectrum_anom = _clamp01((0.18 - rolloff_ratio) / 0.18)
    smooth_penalty = _clamp01((rolloff_ratio - 0.74) / 0.22)
    slope_anom = max(flat_spectrum_anom, smooth_penalty)

    fft_anomaly = _clamp01(
        0.24 * spike_score
        + 0.22 * grid_score
        + 0.20 * narrow_peak_score
        + 0.24 * slope_anom
        + 0.10 * peaks_bonus
    )
    if flat_spectrum_anom >= 0.75 and (spike_score >= 0.35 or narrow_peak_score >= 0.50):
        fft_anomaly = max(fft_anomaly, _clamp01(0.65 + 0.35 * max(spike_score, narrow_peak_score)))

    if spike_score > 0.40 or narrow_peak_score > 0.50:
        notes.append(
            f"Anomali puncak spektral FFT terdeteksi (z-peak={max_spike_z:.2f}, max-to-median={max_to_median:.2f})."
        )
    if flat_spectrum_anom > 0.50:
        notes.append(
            f"Spektrum frekuensi tinggi datar/terbalik menyimpang dari hukum 1/f kamera alami (rolloff={rolloff_ratio:.3f})."
        )
    elif smooth_penalty > 0.45:
        notes.append(f"Penurunan energi frekuensi tinggi tidak alami (rolloff={rolloff_ratio:.2f}).")

    bands = {
        "low_freq_energy": round(low_band, 3),
        "mid_freq_energy": round(mid_band, 3),
        "high_freq_energy": round(high_band, 3),
        "spectral_peak_z": round(max_spike_z, 3),
        "peak_to_median": round(peak_to_median, 3),
        "rolloff_ratio": round(rolloff_ratio, 4),
    }
    return fft_anomaly, bands, notes


def _compute_dct_block_anomaly(gray: np.ndarray) -> tuple[float, list[str]]:
    """Analyze 8x8 DCT AC coefficient statistics & block boundary artifacts."""
    notes: list[str] = []
    h, w = gray.shape
    h8 = (h // 8) * 8
    w8 = (w // 8) * 8
    if h8 < 64 or w8 < 64:
        return 0.25, notes

    crop = gray[:h8, :w8].astype(np.float32)
    blocks = crop.reshape(h8 // 8, 8, w8 // 8, 8).transpose(0, 2, 1, 3).reshape(-1, 8, 8)
    if len(blocks) > 1024:
        step = max(1, len(blocks) // 1024)
        blocks = blocks[::step]

    high_ac_energy = []
    mid_ac_energy = []
    for blk in blocks:
        d = cv2.dct(blk)
        mid_ac_energy.append(float(np.mean(np.abs(d[1:4, 1:4]))))
        high_ac_energy.append(float(np.mean(np.abs(d[4:, 4:]))))

    mid_mean = float(np.mean(mid_ac_energy)) + 1e-5
    high_mean = float(np.mean(high_ac_energy)) + 1e-5
    ac_ratio = high_mean / mid_mean

    row_bound = np.mean(np.abs(crop[7:-1:8, :] - crop[8::8, :]))
    row_inner = np.mean(np.abs(crop[3:-5:8, :] - crop[4:-4:8, :])) + 1e-5
    col_bound = np.mean(np.abs(crop[:, 7:-1:8] - crop[:, 8::8]))
    col_inner = np.mean(np.abs(crop[:, 3:-5:8] - crop[:, 4:-4:8])) + 1e-5
    blocking_index = float(0.5 * ((row_bound / row_inner) + (col_bound / col_inner)))

    # Calibrated so routine messaging JPEG recompression (WhatsApp/Telegram Q=65-75) never false-triggers
    ac_low_anom = _clamp01((0.055 - ac_ratio) / 0.045)
    ac_high_anom = _clamp01((ac_ratio - 0.80) / 0.35)
    block_anom = _clamp01((blocking_index - 1.75) / 1.15)

    dct_anomaly = _clamp01(0.45 * max(ac_low_anom, ac_high_anom) + 0.55 * block_anom)
    if block_anom > 0.45:
        notes.append(f"Artefak batas blok 8x8 DCT ekstrem (blocking_index={blocking_index:.2f}).")
    if ac_low_anom > 0.50:
        notes.append(f"Koefisien AC frekuensi tinggi DCT melemah ekstrem (ac_ratio={ac_ratio:.3f}).")
    return dct_anomaly, notes


def _compute_noise_and_srm_metrics(rgb: np.ndarray) -> tuple[float, float, list[str]]:
    """Run PyTorch SRM high-pass filters and measure spatial noise inconsistency & RGB residual correlation."""
    notes: list[str] = []
    resized = cv2.resize(rgb, (256, 256), interpolation=cv2.INTER_AREA).astype(np.float32) / 255.0

    with torch.no_grad():
        tensor = torch.from_numpy(resized).permute(2, 0, 1).unsqueeze(0)
        residuals_per_ch = []
        for c in range(3):
            ch_t = tensor[:, c : c + 1, :, :]
            res_c = F.conv2d(ch_t, _SRM_KERNELS, padding=2)
            residuals_per_ch.append(res_c)
        srm_stack = torch.cat(residuals_per_ch, dim=1).squeeze(0).numpy()

    srm_energy = np.mean(np.abs(srm_stack), axis=0)

    center = srm_energy[64:192, 64:192]
    border_mask = np.ones_like(srm_energy, dtype=bool)
    border_mask[48:208, 48:208] = False
    border = srm_energy[border_mask]

    center_std = float(np.std(center)) + 1e-6
    border_std = float(np.std(border)) + 1e-6
    spatial_ratio = max(center_std / border_std, border_std / center_std)

    tile_stds = []
    for r in range(0, 256, 32):
        for c in range(0, 256, 32):
            tile_stds.append(float(np.std(srm_energy[r : r + 32, c : c + 32])))
    tile_cv = float(np.std(tile_stds) / (np.mean(tile_stds) + 1e-6))

    global_srm_mean = float(np.mean(srm_energy))
    oversmooth_score = _clamp01((0.0085 - global_srm_mean) / 0.0065)

    r_res = srm_stack[0].ravel()
    g_res = srm_stack[3].ravel()
    b_res = srm_stack[6].ravel()
    corr_rg = float(np.corrcoef(r_res, g_res)[0, 1]) if np.std(r_res) > 1e-7 and np.std(g_res) > 1e-7 else 1.0
    corr_gb = float(np.corrcoef(g_res, b_res)[0, 1]) if np.std(g_res) > 1e-7 and np.std(b_res) > 1e-7 else 1.0
    mean_rgb_corr = 0.5 * (abs(corr_rg) + abs(corr_gb))
    rgb_decorr_score = _clamp01((0.58 - mean_rgb_corr) / 0.45)

    flat = srm_stack[0].ravel()
    std_f = float(np.std(flat)) + 1e-6
    kurt = float(np.mean(((flat - np.mean(flat)) / std_f) ** 4))
    kurt_anom = _clamp01((kurt - 18.0) / 35.0)

    spatial_anom = _clamp01((spatial_ratio - 1.55) / 1.6)
    tile_anom = _clamp01((tile_cv - 0.68) / 0.75)

    noise_residual_anomaly = _clamp01(0.45 * spatial_anom + 0.30 * tile_anom + 0.25 * oversmooth_score)
    srm_artifact_score = _clamp01(0.55 * rgb_decorr_score + 0.25 * oversmooth_score + 0.20 * kurt_anom)

    if spatial_anom > 0.45:
        notes.append(f"Inkonsistensi noise spasial pusat-vs-tepi (rasio={spatial_ratio:.2f}).")
    if rgb_decorr_score > 0.45:
        notes.append(f"Korelasi residu antar-kanal RGB menyimpang dari sensor Bayer (r={mean_rgb_corr:.2f}).")
    if oversmooth_score > 0.5:
        notes.append(f"Permukaan terdeteksi terlalu halus / indikasi sintesis neural (srm={global_srm_mean:.4f}).")

    return noise_residual_anomaly, srm_artifact_score, notes


def _compute_ela_anomaly(pil_image: Image.Image) -> tuple[float, list[str]]:
    """Compute Error Level Analysis (ELA) spatial inconsistency score."""
    notes: list[str] = []
    rgb = pil_image.convert("RGB")
    buf = io.BytesIO()
    rgb.save(buf, format="JPEG", quality=90)
    buf.seek(0)
    recomp = Image.open(buf).convert("RGB")

    diff = np.abs(np.asarray(rgb, dtype=np.float32) - np.asarray(recomp, dtype=np.float32))
    diff_gray = np.mean(diff, axis=2)

    resized = cv2.resize(diff_gray, (256, 256), interpolation=cv2.INTER_AREA)
    patch_means = [
        float(np.mean(resized[r : r + 32, c : c + 32]))
        for r in range(0, 256, 32)
        for c in range(0, 256, 32)
    ]
    ela_mean = float(np.mean(patch_means)) + 1e-5
    ela_p95 = float(np.percentile(patch_means, 95))
    ela_ratio = ela_p95 / ela_mean

    ela_anomaly = _clamp01((ela_ratio - 1.9) / 2.2)
    if ela_anomaly > 0.45:
        notes.append(f"Anomali Error Level Analysis lokal terdeteksi (p95/mean={ela_ratio:.2f}).")
    return ela_anomaly, notes


def analyze_signal_forensics(image_bytes: bytes) -> Path2ForensicsEvidence:
    """Execute full Path 2 pixel/signal + neural forensic analysis purely from image bytes.

    CPU-bound function intended to be invoked inside `asyncio.to_thread(...)`
    in parallel with Path 1 (C2PA + Soft-Binding Recovery).
    """
    t0 = time.perf_counter()

    pil_img = Image.open(io.BytesIO(image_bytes)).convert("RGB")
    rgb = np.asarray(pil_img, dtype=np.uint8)
    gray = cv2.cvtColor(rgb, cv2.COLOR_RGB2GRAY)

    fft_anom, spectral_bands, fft_notes = _compute_fft_spectral_metrics(gray)
    dct_anom, dct_notes = _compute_dct_block_anomaly(gray)
    noise_anom, srm_score, srm_notes = _compute_noise_and_srm_metrics(rgb)
    ela_anom, ela_notes = _compute_ela_anomaly(pil_img)
    swin_cal_prob, swin_raw_prob = _compute_swinv2_ai_probability(pil_img)

    # 1. Physical signal forensics baseline (FFT periodicity, spatial noise mismatch, SRM Bayer residuals, DCT/ELA)
    weighted_signal = (
        0.36 * fft_anom
        + 0.10 * dct_anom
        + 0.24 * noise_anom
        + 0.22 * srm_score
        + 0.08 * ela_anom
    )
    top_two_synth = float(np.mean(sorted([fft_anom, noise_anom, srm_score], reverse=True)[:2]))
    signal_score = _clamp01(0.60 * weighted_signal + 0.40 * top_two_synth)
    # Require severe FFT spectral periodicity (or corroborated FFT + SRM/spatial noise) for signal-only RED override
    if fft_anom >= 0.82 or (fft_anom >= 0.68 and max(srm_score, noise_anom) >= 0.55):
        signal_score = _clamp01(max(signal_score, 0.92 * max(fft_anom, top_two_synth)))

    # 2. Fuse Pretrained SwinV2 Neural AI Detector (when loaded) with physical signal forensics
    neural_notes: list[str] = []
    if swin_cal_prob is not None and swin_raw_prob is not None:
        spectral_bands["swinv2_calibrated_ai_prob"] = round(swin_cal_prob, 4)
        spectral_bands["swinv2_raw_ai_prob"] = round(swin_raw_prob, 4)
        # Dampen single-cue portrait bokeh / plain-backdrop noise scores when both SwinV2 and FFT confirm natural optics
        effective_signal = (
            signal_score * (0.55 + 0.45 * swin_cal_prob) if fft_anom < 0.65 else signal_score
        )
        neural_score = _clamp01(max(swin_cal_prob, (0.55 * srm_score * (0.40 + 0.60 * swin_cal_prob)) + 0.35 * swin_cal_prob))
        forensic_fake_score = _clamp01(max(effective_signal, 0.93 * swin_cal_prob + 0.07 * effective_signal))
        if swin_cal_prob >= 0.72:
            neural_notes.append(
                f"Detektor neural SwinV2 mengidentifikasi pola visual AI generatif tingkat tinggi "
                f"(calibrated={swin_cal_prob:.3f}, raw={swin_raw_prob:.3f})."
            )
        elif swin_cal_prob >= 0.48:
            neural_notes.append(
                f"Detektor neural SwinV2 mendeteksi indikasi moderat fitur sintetis "
                f"(calibrated={swin_cal_prob:.3f}, raw={swin_raw_prob:.3f})."
            )
    else:
        neural_score = srm_score
        if max(fft_anom, srm_score) >= 0.82:
            forensic_fake_score = _clamp01(max(signal_score, 0.90 * max(fft_anom, srm_score)))
        else:
            forensic_fake_score = signal_score

    regeneration_attack_suspected = bool(
        (fft_anom >= 0.65 and (noise_anom >= 0.45 or neural_score >= 0.45 or dct_anom >= 0.55))
        or (neural_score >= 0.75 and noise_anom >= 0.60)
        or forensic_fake_score >= 0.75
    )

    notes = neural_notes + fft_notes + dct_notes + srm_notes + ela_notes
    if not notes:
        notes.append(
            "Detektor neural SwinV2 serta distribusi spektral FFT, blok DCT, residu SRM, dan ELA konsisten dengan citra kamera alami."
        )

    latency_ms = (time.perf_counter() - t0) * 1000.0
    return Path2ForensicsEvidence(
        forensic_fake_score=round(forensic_fake_score, 4),
        fft_high_freq_anomaly=round(fft_anom, 4),
        dct_block_anomaly=round(dct_anom, 4),
        noise_residual_anomaly=round(noise_anom, 4),
        ela_compression_anomaly=round(ela_anom, 4),
        neural_artifact_score=round(neural_score, 4),
        regeneration_attack_suspected=regeneration_attack_suspected,
        path2_latency_ms=round(latency_ms, 2),
        spectral_bands=spectral_bands,
        analysis_notes=notes,
    )

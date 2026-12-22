"""Path 2: Independent Signal Forensics Engine (FFT, DCT, SRM PyTorch Residuals, Noise & ELA).

Strictly obeys Antigravity Coding Rules:
- Rule 2: ZERO filename inspection or hardcoded logic; scores are computed solely from pixel/signal data.
- Rule 4: Completely independent of Path 1 (C2PA / Soft-Binding); never receives Path 1 state.
"""
from __future__ import annotations

import io
import time

import cv2
import numpy as np
import torch
import torch.nn.functional as F
from PIL import Image

from app.schemas.contracts import Path2ForensicsEvidence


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
    # Shape: (3, 1, 5, 5) for depthwise / grayscale convolution
    return torch.from_numpy(kernels).unsqueeze(1)


_SRM_KERNELS = _build_srm_kernels()


def _clamp01(value: float) -> float:
    return float(max(0.0, min(1.0, value)))


def _compute_fft_spectral_metrics(gray: np.ndarray) -> tuple[float, dict[str, float], list[str]]:
    """Analyze 2D FFT radial power spectrum for GAN/Diffusion periodic peaks & unnatural roll-off."""
    notes: list[str] = []
    # Standardize to 512x512 with Hann window to prevent edge leakage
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

    # Energy across low, mid, high frequency bands
    low_band = float(np.mean(radial_profile[4:32]))
    mid_band = float(np.mean(radial_profile[32:128]))
    high_band = float(np.mean(radial_profile[128:max_r]))

    # 1. Detect narrowband spectral spikes (checkerboard / transposed-conv / upsampling grid artifacts)
    # Compare radial profile against local smoothed baseline (moving average window=9)
    mid_high = radial_profile[20 : max_r - 4]
    kernel = np.ones(9, dtype=np.float64) / 9.0
    smooth = np.convolve(mid_high, kernel, mode="same")
    residual_spikes = mid_high[4:-4] - smooth[4:-4]
    spike_std = float(np.std(residual_spikes)) + 1e-6
    max_spike_z = float(np.max(residual_spikes) / spike_std) if residual_spikes.size > 0 else 0.0
    # Count prominent spectral peaks (z > 3.2)
    prominent_peaks = int(np.sum(residual_spikes > max(0.35, 3.0 * spike_std)))

    # 2. Measure 2D azimuthal grid periodicity on mid-high frequencies (strong in GAN/Diffusion upsamplers)
    ring_mask = (radii >= 24) & (radii <= 215)
    ring_vals = mag[ring_mask]
    ring_p999 = float(np.percentile(ring_vals, 99.9))
    ring_max = float(np.max(ring_vals))
    ring_med = float(np.median(ring_vals))
    peak_to_median = ring_p999 - ring_med
    max_to_median = ring_max - ring_med

    # 3. Natural 1/f^alpha spectral roll-off check:
    # Natural camera images exhibit positive decay (low_band > high_band, rolloff_ratio ~0.22..0.70).
    # Flat/inverted spectra (rolloff_ratio < 0.16) indicate periodic synthetic/adversarial noise;
    # ultra-steep drop (> 0.74) indicates neural over-smoothing / heavy regeneration blur.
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
    # Strong single-signature boost when both periodic spikes and non-1/f slope co-occur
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
    # Sample up to 64x64 grid of 8x8 blocks for fast CPU execution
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

    # Block boundary discontinuity (double compression / splicing / heavy recompression)
    row_bound = np.mean(np.abs(crop[7:-1:8, :] - crop[8::8, :]))
    row_inner = np.mean(np.abs(crop[3:-5:8, :] - crop[4:-4:8, :])) + 1e-5
    col_bound = np.mean(np.abs(crop[:, 7:-1:8] - crop[:, 8::8]))
    col_inner = np.mean(np.abs(crop[:, 3:-5:8] - crop[:, 4:-4:8])) + 1e-5
    blocking_index = float(0.5 * ((row_bound / row_inner) + (col_bound / col_inner)))

    # Abnormal AC ratio: calibrated so routine messaging JPEG recompression (WhatsApp/Telegram Q=65-75,
    # which typically yields ac_ratio ~0.05..0.12 and blocking_index ~1.4..1.9) does not false-trigger.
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

    # 1. PyTorch SRM convolutional residual maps per RGB channel
    with torch.no_grad():
        tensor = torch.from_numpy(resized).permute(2, 0, 1).unsqueeze(0)  # (1, 3, 256, 256)
        residuals_per_ch = []
        for c in range(3):
            ch_t = tensor[:, c : c + 1, :, :]
            res_c = F.conv2d(ch_t, _SRM_KERNELS, padding=2)  # (1, 3, 256, 256)
            residuals_per_ch.append(res_c)
        srm_stack = torch.cat(residuals_per_ch, dim=1).squeeze(0).numpy()  # (9, 256, 256)

    # Energy map across all 9 SRM residual channels
    srm_energy = np.mean(np.abs(srm_stack), axis=0)

    # 2. Spatial noise inconsistency: compare inner face/subject region vs outer border region
    # Face-swap / inpainted deepfakes often exhibit sharply different noise floor between center and periphery
    center = srm_energy[64:192, 64:192]
    border_mask = np.ones_like(srm_energy, dtype=bool)
    border_mask[48:208, 48:208] = False
    border = srm_energy[border_mask]

    center_std = float(np.std(center)) + 1e-6
    border_std = float(np.std(border)) + 1e-6
    spatial_ratio = max(center_std / border_std, border_std / center_std)

    # 3. Also inspect patch-level noise variance uniformity across 8x8 grid of 32x32 tiles
    tile_stds = []
    for r in range(0, 256, 32):
        for c in range(0, 256, 32):
            tile_stds.append(float(np.std(srm_energy[r : r + 32, c : c + 32])))
    tile_cv = float(np.std(tile_stds) / (np.mean(tile_stds) + 1e-6))

    # 4. Overall noise floor: ultra-smooth synthetic images have near-zero SRM residual mean
    global_srm_mean = float(np.mean(srm_energy))
    oversmooth_score = _clamp01((0.0085 - global_srm_mean) / 0.0065)

    # 5. Cross-channel RGB residual correlation (real camera demosaicing vs synthetic independent/decorrelated artifacts)
    r_res = srm_stack[0].ravel()
    g_res = srm_stack[3].ravel()
    b_res = srm_stack[6].ravel()
    corr_rg = float(np.corrcoef(r_res, g_res)[0, 1]) if np.std(r_res) > 1e-7 and np.std(g_res) > 1e-7 else 1.0
    corr_gb = float(np.corrcoef(g_res, b_res)[0, 1]) if np.std(g_res) > 1e-7 and np.std(b_res) > 1e-7 else 1.0
    mean_rgb_corr = 0.5 * (abs(corr_rg) + abs(corr_gb))
    # Very low inter-channel correlation (< 0.50) indicates non-Bayer synthetic generation or heavy channel tampering
    rgb_decorr_score = _clamp01((0.58 - mean_rgb_corr) / 0.45)

    # 6. Residual kurtosis (synthetic periodic grids / spliced edges push SRM kurtosis abnormally high)
    flat = srm_stack[0].ravel()
    std_f = float(np.std(flat)) + 1e-6
    kurt = float(np.mean(((flat - np.mean(flat)) / std_f) ** 4))
    kurt_anom = _clamp01((kurt - 18.0) / 35.0)

    spatial_anom = _clamp01((spatial_ratio - 1.55) / 1.6)
    tile_anom = _clamp01((tile_cv - 0.68) / 0.75)

    noise_residual_anomaly = _clamp01(0.45 * spatial_anom + 0.30 * tile_anom + 0.25 * oversmooth_score)
    neural_artifact_score = _clamp01(0.55 * rgb_decorr_score + 0.25 * oversmooth_score + 0.20 * kurt_anom)
    if rgb_decorr_score >= 0.75:
        neural_artifact_score = max(neural_artifact_score, rgb_decorr_score)

    if spatial_anom > 0.45:
        notes.append(f"Inkonsistensi noise spasial pusat-vs-tepi (rasio={spatial_ratio:.2f}).")
    if rgb_decorr_score > 0.45:
        notes.append(f"Korelasi residu antar-kanal RGB menyimpang dari sensor Bayer (r={mean_rgb_corr:.2f}).")
    if oversmooth_score > 0.5:
        notes.append(f"Permukaan terdeteksi terlalu halus / indikasi sintesis neural (srm={global_srm_mean:.4f}).")

    return noise_residual_anomaly, neural_artifact_score, notes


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

    # Compute block-wise ELA energy dispersion (splicing/face-swap creates localized high ELA patches)
    resized = cv2.resize(diff_gray, (256, 256), interpolation=cv2.INTER_AREA)
    patch_means = [
        float(np.mean(resized[r : r + 32, c : c + 32]))
        for r in range(0, 256, 32)
        for c in range(0, 256, 32)
    ]
    ela_mean = float(np.mean(patch_means)) + 1e-5
    ela_p95 = float(np.percentile(patch_means, 95))
    ela_ratio = ela_p95 / ela_mean

    # Very high localized ELA ratio indicates localized manipulation/splicing
    ela_anomaly = _clamp01((ela_ratio - 1.9) / 2.2)
    if ela_anomaly > 0.45:
        notes.append(f"Anomali Error Level Analysis lokal terdeteksi (p95/mean={ela_ratio:.2f}).")
    return ela_anomaly, notes


def analyze_signal_forensics(image_bytes: bytes) -> Path2ForensicsEvidence:
    """Execute full Path 2 signal-level forensic analysis purely from image bytes.

    CPU-bound function intended to be invoked inside `asyncio.to_thread(...)`
    in parallel with Path 1 (C2PA + Soft-Binding Recovery).
    """
    t0 = time.perf_counter()

    pil_img = Image.open(io.BytesIO(image_bytes)).convert("RGB")
    rgb = np.asarray(pil_img, dtype=np.uint8)
    gray = cv2.cvtColor(rgb, cv2.COLOR_RGB2GRAY)

    fft_anom, spectral_bands, fft_notes = _compute_fft_spectral_metrics(gray)
    dct_anom, dct_notes = _compute_dct_block_anomaly(gray)
    noise_anom, neural_score, srm_notes = _compute_noise_and_srm_metrics(rgb)
    ela_anom, ela_notes = _compute_ela_anomaly(pil_img)

    # Weighted aggregation: JPEG compression cues (DCT/ELA) are supporting evidence only,
    # because messaging apps (WhatsApp, Telegram, Instagram) aggressively recompress genuine photos.
    # Only non-compression synthetic cues (FFT spectral anomalies, spatial noise mismatch,
    # PyTorch SRM Bayer decorrelation) may elevate a score into the high-confidence RED zone (>= 0.75).
    weighted = (
        0.36 * fft_anom
        + 0.10 * dct_anom
        + 0.24 * noise_anom
        + 0.22 * neural_score
        + 0.08 * ela_anom
    )
    synthetic_cues = [fft_anom, noise_anom, neural_score]
    top_two_synth = float(np.mean(sorted(synthetic_cues, reverse=True)[:2]))
    # Only hard spectral periodicity (FFT) or severe Bayer RGB decorrelation (SRM)
    # may solo-override into RED; optical bokeh / smartphone denoise (`noise_anom`)
    # and JPEG recompression (`dct_anom` / `ela_anom`) require multi-cue corroboration.
    hard_synth_cue = max(fft_anom, neural_score)

    base_score = _clamp01(0.60 * weighted + 0.40 * top_two_synth)
    if hard_synth_cue >= 0.82:
        forensic_fake_score = _clamp01(max(base_score, 0.90 * hard_synth_cue))
    else:
        forensic_fake_score = base_score

    regeneration_attack_suspected = bool(
        (fft_anom >= 0.65 and (noise_anom >= 0.45 or neural_score >= 0.45 or dct_anom >= 0.55))
        or (neural_score >= 0.75 and noise_anom >= 0.60)
        or forensic_fake_score >= 0.75
    )

    notes = fft_notes + dct_notes + srm_notes + ela_notes
    if not notes:
        notes.append(
            "Distribusi spektral FFT, blok DCT, residu SRM, dan ELA konsisten dengan citra kamera alami."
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

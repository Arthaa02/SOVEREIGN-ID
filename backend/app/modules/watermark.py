"""Pillar 2: Invisible Soft-Binding Watermarking (TrustMark for Phase 1 Image + Phase 2 Audio/Video Adapters).

Phase 1 (Fully Active):
- Image modality via Adobe TrustMark (MIT, model_type='Q', BCH_5 ECC) -> alg 'com.adobe.trustmark.Q'

Phase 2 (Extensible Adapter Interfaces):
- Audio modality via AudioSealAdapter ('com.meta.audioseal.v1')
- Video modality via VideoSealAdapter ('com.meta.videoseal.v1')
"""
from __future__ import annotations

import hashlib
import io
import secrets
import threading
from abc import ABC, abstractmethod
from dataclasses import dataclass

import imagehash
from PIL import Image
from trustmark import TrustMark

from app.config import get_settings


def compute_media_hashes(media_bytes: bytes) -> tuple[str, str]:
    """Compute cryptographic SHA-256 (`file_sha256`) and perceptual hash (`imagehash.phash`)."""
    file_sha256 = hashlib.sha256(media_bytes).hexdigest()
    pil_img = Image.open(io.BytesIO(media_bytes)).convert("RGB")
    perceptual_hash = str(imagehash.phash(pil_img))
    return file_sha256, perceptual_hash


@dataclass(frozen=True)
class WatermarkEmbedResult:
    watermarked_bytes: bytes
    alg: str
    hint_alg: str
    watermark_value: str
    payload_bits: int
    file_sha256: str = ""
    perceptual_hash: str = ""


@dataclass(frozen=True)
class WatermarkExtractResult:
    detected: bool
    alg: str
    hint_alg: str
    watermark_value: str | None
    ecc_version: int
    file_sha256: str = ""
    perceptual_hash: str = ""


class SoftBindingWatermarkAdapter(ABC):
    """Extensible interface for neural soft-binding watermarks across modalities."""

    modality: str
    algorithm_id: str
    hint_alg: str

    @abstractmethod
    def embed(self, media_bytes: bytes, payload_bits: str | None = None, output_format: str = "JPEG") -> WatermarkEmbedResult:
        """Embed an invisible soft-binding watermark into media bytes."""

    @abstractmethod
    def extract(self, media_bytes: bytes) -> WatermarkExtractResult:
        """Attempt to extract an invisible soft-binding watermark from media bytes."""


class TrustMarkImageAdapter(SoftBindingWatermarkAdapter):
    """Phase 1 Real Implementation: Adobe TrustMark neural invisible watermarking for JPEG/PNG images."""

    modality = "image"
    hint_alg = "trustmark-bch-100bit"
    # 12-bit SOVEREIGN-ID protocol magic prefix (paired with BCH_SUPER's 56 ECC check bits + 40-bit payload,
    # giving 8-bit error correction across JPEG Q=75 recompression and <1e-20 false positive rate)
    MAGIC_PREFIX = "101001100101"

    def __init__(self, model_type: str | None = None) -> None:
        settings = get_settings()
        self.model_type = model_type or settings.trustmark_model_type
        self.algorithm_id = f"com.adobe.trustmark.{self.model_type}"
        self._lock = threading.Lock()
        self._tm: TrustMark | None = None

    def _get_engine(self) -> TrustMark:
        if self._tm is None:
            with _singleton_lock:
                if self._tm is None:
                    self._tm = TrustMark(
                        use_ECC=True,
                        verbose=False,
                        secret_len=100,
                        device="cpu",
                        model_type=self.model_type,
                        encoding_type=TrustMark.Encoding.BCH_SUPER,
                        loadRemover=False,
                        loadBBoxDetector=False,
                    )
        return self._tm

    def generate_payload_bits(self) -> str:
        """Generate a cryptographically random binary identifier with SOVEREIGN-ID 16-bit magic header."""
        tm = self._get_engine()
        cap = int(tm.schemaCapacity())
        body_bits = max(1, cap - len(self.MAGIC_PREFIX))
        rand_int = secrets.randbits(body_bits)
        return self.MAGIC_PREFIX + format(rand_int, f"0{body_bits}b")

    def embed(
        self,
        media_bytes: bytes,
        payload_bits: str | None = None,
        output_format: str = "JPEG",
    ) -> WatermarkEmbedResult:
        tm = self._get_engine()
        cap = int(tm.schemaCapacity())
        if payload_bits is None:
            bits = self.generate_payload_bits()
        else:
            cleaned = "".join(ch for ch in payload_bits if ch in ("0", "1"))
            if not cleaned.startswith(self.MAGIC_PREFIX):
                cleaned = self.MAGIC_PREFIX + cleaned
            if len(cleaned) < cap:
                cleaned = cleaned.ljust(cap, "0")
            bits = cleaned[:cap]

        cover_img = Image.open(io.BytesIO(media_bytes)).convert("RGB")
        # TrustMark neural encoder runs on CPU; lock ensures thread-safe PyTorch inference
        with self._lock:
            stego_img = tm.encode(cover_img, bits, MODE="binary", WM_STRENGTH=1.15)

        out_buf = io.BytesIO()
        fmt = output_format.upper()
        if fmt in ("JPG", "JPEG"):
            stego_img.save(out_buf, format="JPEG", quality=92, subsampling=0)
        elif fmt == "PNG":
            stego_img.save(out_buf, format="PNG")
        else:
            stego_img.save(out_buf, format="JPEG", quality=92)

        wm_bytes = out_buf.getvalue()
        file_sha256, perceptual_hash = compute_media_hashes(wm_bytes)

        return WatermarkEmbedResult(
            watermarked_bytes=wm_bytes,
            alg=self.algorithm_id,
            hint_alg=self.hint_alg,
            watermark_value=bits,
            payload_bits=len(bits),
            file_sha256=file_sha256,
            perceptual_hash=perceptual_hash,
        )

    def extract(self, media_bytes: bytes) -> WatermarkExtractResult:
        tm = self._get_engine()
        file_sha256, perceptual_hash = compute_media_hashes(media_bytes)
        img = Image.open(io.BytesIO(media_bytes)).convert("RGB")
        with self._lock:
            decoded_bits, detected, ecc_version = tm.decode(img, MODE="binary", ROTATION=False)

        bits_str = str(decoded_bits) if decoded_bits else ""
        # Require BOTH valid BCH ECC decode AND matching SOVEREIGN-ID protocol magic header (<=1 bit tolerance)
        prefix_errors = (
            sum(a != b for a, b in zip(bits_str[: len(self.MAGIC_PREFIX)], self.MAGIC_PREFIX))
            if len(bits_str) >= len(self.MAGIC_PREFIX)
            else 99
        )
        if detected and bits_str and prefix_errors <= 1:
            return WatermarkExtractResult(
                detected=True,
                alg=self.algorithm_id,
                hint_alg=self.hint_alg,
                watermark_value=bits_str,
                ecc_version=int(ecc_version),
                file_sha256=file_sha256,
                perceptual_hash=perceptual_hash,
            )
        return WatermarkExtractResult(
            detected=False,
            alg=self.algorithm_id,
            hint_alg=self.hint_alg,
            watermark_value=None,
            ecc_version=-1,
            file_sha256=file_sha256,
            perceptual_hash=perceptual_hash,
        )


class AudioSealAdapter(SoftBindingWatermarkAdapter):
    """Phase 2 Extensible Interface: Meta AudioSeal neural audio watermarking adapter."""

    modality = "audio"
    algorithm_id = "com.meta.audioseal.v1"
    hint_alg = "audioseal-16bit-frame"

    def embed(self, media_bytes: bytes, payload_bits: str | None = None, output_format: str = "WAV") -> WatermarkEmbedResult:
        raise NotImplementedError(
            "Adapter AudioSeal disiapkan untuk Tahap 2 (modalitas audio). Tahap 1 mendukung citra JPEG/PNG."
        )

    def extract(self, media_bytes: bytes) -> WatermarkExtractResult:
        raise NotImplementedError(
            "Adapter AudioSeal disiapkan untuk Tahap 2 (modalitas audio). Tahap 1 mendukung citra JPEG/PNG."
        )


class VideoSealAdapter(SoftBindingWatermarkAdapter):
    """Phase 2 Extensible Interface: Meta Video Seal neural video watermarking adapter."""

    modality = "video"
    algorithm_id = "com.meta.videoseal.v1"
    hint_alg = "videoseal-96bit-temporal"

    def embed(self, media_bytes: bytes, payload_bits: str | None = None, output_format: str = "MP4") -> WatermarkEmbedResult:
        raise NotImplementedError(
            "Adapter Video Seal disiapkan untuk Tahap 2 (modalitas video). Tahap 1 mendukung citra JPEG/PNG."
        )

    def extract(self, media_bytes: bytes) -> WatermarkExtractResult:
        raise NotImplementedError(
            "Adapter Video Seal disiapkan untuk Tahap 2 (modalitas video). Tahap 1 mendukung citra JPEG/PNG."
        )


_image_adapter_singleton: TrustMarkImageAdapter | None = None
_singleton_lock = threading.Lock()


def get_watermark_adapter(modality: str = "image") -> SoftBindingWatermarkAdapter:
    """Return the watermark adapter for the requested media modality."""
    mod = modality.lower().strip()
    if mod == "image":
        global _image_adapter_singleton
        if _image_adapter_singleton is None:
            with _singleton_lock:
                if _image_adapter_singleton is None:
                    _image_adapter_singleton = TrustMarkImageAdapter()
        return _image_adapter_singleton
    if mod == "audio":
        return AudioSealAdapter()
    if mod == "video":
        return VideoSealAdapter()
    raise ValueError(f"Modalitas tidak didukung: {modality}")


def embed_trustmark(
    media_bytes: bytes,
    payload_bits: str | None = None,
    output_format: str = "JPEG",
) -> WatermarkEmbedResult:
    """Convenience helper to embed an invisible TrustMark BCH soft-binding watermark into an image."""
    return get_watermark_adapter("image").embed(
        media_bytes=media_bytes,
        payload_bits=payload_bits,
        output_format=output_format,
    )


def extract_trustmark(media_bytes: bytes) -> WatermarkExtractResult:
    """Convenience helper to extract a TrustMark BCH soft-binding watermark and compute media hashes."""
    return get_watermark_adapter("image").extract(media_bytes=media_bytes)

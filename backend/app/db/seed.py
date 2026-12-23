"""Idempotent Soft-Binding Registry seeder for the 4 official demo samples.

Reads ONLY non-sensitive C2PA manifest & TrustMark lookup metadata from
`samples/soft_binding_seed.json` (zero secrets, zero raw biometrics) so fresh
cloud PostgreSQL databases immediately support `04_deepfake_stripped.jpg` recovery
via `POST /api/matches/byContent`.
"""
from __future__ import annotations

import json
import logging
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.config import get_settings
from app.db.database import SessionLocal
from app.db.models import SoftBindingRegistry

logger = logging.getLogger("sovereign_id.seed")


def seed_soft_binding_registry() -> int:
    """Upsert missing sample soft-binding records from `samples/soft_binding_seed.json`."""
    settings = get_settings()
    seed_path: Path = settings.resolve_path(settings.samples_dir) / "soft_binding_seed.json"
    if not seed_path.is_file():
        return 0

    try:
        entries = json.loads(seed_path.read_text(encoding="utf-8"))
    except Exception as exc:
        logger.warning("Failed to parse soft_binding_seed.json: %s", exc)
        return 0

    if not isinstance(entries, list) or not entries:
        return 0

    inserted = 0
    with SessionLocal() as db:
        for item in entries:
            manifest_id = str(item.get("manifest_id", "")).strip()
            alg = str(item.get("alg", "")).strip()
            watermark_value = str(item.get("watermark_value", "")).strip()
            if not (manifest_id and alg and watermark_value):
                continue

            existing = db.execute(
                select(SoftBindingRegistry).where(SoftBindingRegistry.manifest_id == manifest_id)
            ).scalar_one_or_none()
            if existing is not None:
                continue

            db.add(
                SoftBindingRegistry(
                    manifest_id=manifest_id,
                    alg=alg,
                    watermark_value=watermark_value,
                    content_sha256=str(item.get("content_sha256", "")),
                    perceptual_hash=str(item.get("perceptual_hash", "")),
                    manifest_json=dict(item.get("manifest_json") or {}),
                )
            )
            try:
                db.commit()
                inserted += 1
            except IntegrityError:
                # Concurrent container cold-start already inserted this manifest_id
                db.rollback()

        if inserted:
            logger.info("Seeded %d sample record(s) into soft_binding_registry.", inserted)

    return inserted

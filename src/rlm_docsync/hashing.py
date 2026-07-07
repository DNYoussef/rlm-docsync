"""Canonical SHA-256 helper shared by the runner, evidence chain, and sanitizer."""

from __future__ import annotations

import hashlib


def _sha256_text(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()

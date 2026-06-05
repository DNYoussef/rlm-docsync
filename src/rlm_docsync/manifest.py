"""Load and validate guardspine.docs.yaml manifests.

Matches the GS-S2 DocManifest spec. Uses only stdlib (no PyYAML). JSON
manifests and the documented guardspine.docs.yaml subset are supported.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class EvidenceSpec:
    """Where to look for evidence of a claim."""

    type: str  # "code" | "markdown"
    pattern: str  # regex or literal to search for
    scope: str = ""  # directory or file scope (empty = whole repo)


@dataclass(frozen=True)
class DocEntry:
    """A single document registered in the manifest."""

    path: str
    mode: str  # "spec-first" | "reality-first"
    claims: list[ClaimEntry] = field(default_factory=list)


@dataclass(frozen=True)
class ClaimEntry:
    """A claim declared in the manifest."""

    id: str
    text: str
    evidence: list[EvidenceSpec] = field(default_factory=list)


@dataclass(frozen=True)
class DocManifest:
    """Top-level manifest loaded from guardspine.docs.yaml."""

    version: str
    docs: list[DocEntry] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Loaders
# ---------------------------------------------------------------------------

def _parse_yaml_scalar(raw: str) -> Any:
    value = raw.strip()
    if value == "":
        return ""
    if value == "[]":
        return []
    if value == "{}":
        return {}
    if value in ("true", "false"):
        return value == "true"
    if (
        len(value) >= 2
        and ((value[0] == value[-1] == '"') or (value[0] == value[-1] == "'"))
    ):
        return value[1:-1]
    return value


def _split_yaml_key_value(text: str, line_no: int) -> tuple[str, Any]:
    if ":" not in text:
        raise ValueError(f"manifest YAML line {line_no}: expected key: value")
    key, value = text.split(":", 1)
    key = key.strip()
    if not key:
        raise ValueError(f"manifest YAML line {line_no}: missing key")
    return key, _parse_yaml_scalar(value)


def _assign_inline_mapping(raw: str, target: dict[str, Any], line_no: int) -> None:
    if raw:
        key, value = _split_yaml_key_value(raw, line_no)
        target[key] = value


def _load_guardspine_yaml_subset(text: str) -> dict[str, Any]:
    """Parse the documented guardspine.docs.yaml subset.

    This intentionally is not a general-purpose YAML parser.  It supports the
    manifest shape used in README/examples: top-level scalars plus ``docs``,
    ``claims``, and ``evidence`` lists of mappings.  Unsupported shapes fail with
    a clear ValueError instead of surfacing a raw JSONDecodeError.
    """
    data: dict[str, Any] = {}
    current_doc: dict[str, Any] | None = None
    current_claim: dict[str, Any] | None = None
    current_evidence: dict[str, Any] | None = None

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        line = raw_line.strip()

        if indent == 0:
            key, value = _split_yaml_key_value(line, line_no)
            if value == "":
                if key == "docs":
                    data[key] = []
                else:
                    data[key] = {}
            else:
                data[key] = value
            current_doc = None
            current_claim = None
            current_evidence = None
            continue

        if indent == 2 and line.startswith("- "):
            current_doc = {}
            data.setdefault("docs", []).append(current_doc)
            current_claim = None
            current_evidence = None
            _assign_inline_mapping(line[2:].strip(), current_doc, line_no)
            continue

        if indent == 4 and current_doc is not None:
            key, value = _split_yaml_key_value(line, line_no)
            if value == "" and key == "claims":
                current_doc[key] = []
            else:
                current_doc[key] = value
            current_claim = None
            current_evidence = None
            continue

        if indent == 6 and line.startswith("- ") and current_doc is not None:
            current_claim = {}
            current_doc.setdefault("claims", []).append(current_claim)
            current_evidence = None
            _assign_inline_mapping(line[2:].strip(), current_claim, line_no)
            continue

        if indent == 8 and current_claim is not None:
            key, value = _split_yaml_key_value(line, line_no)
            if value == "" and key == "evidence":
                current_claim[key] = []
            else:
                current_claim[key] = value
            current_evidence = None
            continue

        if indent == 10 and line.startswith("- ") and current_claim is not None:
            current_evidence = {}
            current_claim.setdefault("evidence", []).append(current_evidence)
            _assign_inline_mapping(line[2:].strip(), current_evidence, line_no)
            continue

        if indent == 12 and current_evidence is not None:
            key, value = _split_yaml_key_value(line, line_no)
            current_evidence[key] = value
            continue

        raise ValueError(
            f"manifest YAML line {line_no}: unsupported structure or indentation"
        )

    return data

def _parse_evidence_spec(raw: dict[str, Any]) -> EvidenceSpec:
    return EvidenceSpec(
        type=str(raw.get("type", "code")),
        pattern=str(raw.get("pattern", "")),
        scope=str(raw.get("scope", "")),
    )


def _parse_claim_entry(raw: dict[str, Any]) -> ClaimEntry:
    evidence = [
        _parse_evidence_spec(e)
        for e in raw.get("evidence", [])
    ]
    return ClaimEntry(
        id=str(raw["id"]),
        text=str(raw["text"]),
        evidence=evidence,
    )


def _parse_doc_entry(raw: dict[str, Any]) -> DocEntry:
    claims = [_parse_claim_entry(c) for c in raw.get("claims", [])]
    return DocEntry(
        path=str(raw["path"]),
        mode=str(raw.get("mode", "spec-first")),
        claims=claims,
    )


def load_manifest_from_dict(data: dict[str, Any]) -> DocManifest:
    """Build a DocManifest from an already-parsed dict.

    This avoids a hard dependency on PyYAML.  Callers can parse YAML
    with any library they prefer and hand the resulting dict here.
    """
    version = str(data.get("version", "1.0"))
    docs = [_parse_doc_entry(d) for d in data.get("docs", [])]
    return DocManifest(version=version, docs=docs)


def load_manifest(path: str | Path) -> DocManifest:
    """Load a manifest from a JSON or documented YAML-subset file."""
    manifest_path = Path(path)
    text = manifest_path.read_text(encoding="utf-8")
    if manifest_path.suffix.lower() in (".yaml", ".yml"):
        data = _load_guardspine_yaml_subset(text)
    else:
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(
                f"{manifest_path}: manifest must be valid JSON or guardspine.docs.yaml"
            ) from exc
    return load_manifest_from_dict(data)


def validate_manifest(manifest: DocManifest) -> list[str]:
    """Return a list of validation errors (empty means valid)."""
    errors: list[str] = []
    if not manifest.version:
        errors.append("manifest.version is required")
    if not manifest.docs:
        errors.append("manifest.docs must contain at least one entry")
    seen_ids: set[str] = set()
    for doc in manifest.docs:
        if not doc.path:
            errors.append("doc entry missing 'path'")
        if doc.mode not in ("spec-first", "reality-first"):
            errors.append(
                f"doc '{doc.path}': mode must be 'spec-first' or "
                f"'reality-first', got '{doc.mode}'"
            )
        for claim in doc.claims:
            if not claim.id:
                errors.append(f"doc '{doc.path}': claim missing 'id'")
            elif claim.id in seen_ids:
                errors.append(f"duplicate claim id: {claim.id}")
            else:
                seen_ids.add(claim.id)
            if not claim.text:
                errors.append(
                    f"doc '{doc.path}': claim '{claim.id}' missing 'text'"
                )
    return errors

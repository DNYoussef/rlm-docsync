"""DocEvidencePack: the output artifact of a doc-sync run.

Each pack is a JSON document with a SHA-256 hash chain so that any
consumer can independently verify that no entries were tampered with
or reordered after the run completed.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from .claims import ClaimResult
from .hashing import _sha256_text as _sha256


@dataclass
class DocEvidencePack:
    """Immutable evidence pack produced by a doc-sync run."""

    manifest_hash: str  # SHA-256 of the manifest file content
    runner: str = "rlm-docsync"
    runner_version: str = "0.2.0"
    timestamp: str = ""
    #: Ordered list of :class:`ClaimResult` objects produced by the run.
    #: Each entry corresponds to one claim evaluated against source evidence.
    results: list[ClaimResult] = field(default_factory=list)
    #: Legacy chain view (list of chain_hash values), kept for compatibility.
    hash_chain: list[str] = field(default_factory=list)
    #: Canonical v0.2.x immutability proof.
    immutability_proof: dict[str, Any] = field(default_factory=dict)
    #: Optional sanitization attestation summary.
    sanitization: dict[str, Any] | None = None

    def __post_init__(self) -> None:
        if not self.timestamp:
            self.timestamp = (
                datetime.now(timezone.utc)
                .isoformat(timespec="seconds")
            )

    # ------------------------------------------------------------------
    # Hash chain
    # ------------------------------------------------------------------

    #: content_type of the sequence-0 metadata header link (v0.2.0+).
    _HEADER_TYPE = "guardspine/rlm-docsync-header"

    def _header_content(self) -> dict[str, Any]:
        """Canonical metadata covered by the sequence-0 header link.

        Recomputed identically by verify(); tampering any of these fields
        breaks the chain.
        """
        return {
            "manifest_hash": self.manifest_hash,
            "runner": self.runner,
            "runner_version": self.runner_version,
            "timestamp": self.timestamp,
            "sanitization": self.sanitization,
        }

    def build_hash_chain(self) -> list[str]:
        """Build canonical v0.2.x proof and update legacy hash_chain view.

        Sequence 0 is a metadata header link covering manifest_hash/runner/
        timestamp/sanitization; claim links run at sequence 1..N. root_hash
        covers the header and all claim links, so editing pack metadata after
        the fact is tamper-evident.
        """
        header_content = self._header_content()
        header_json = json.dumps(header_content, sort_keys=True, separators=(",", ":"))
        header_hash = _sha256(header_json)
        header_chain_hash = _sha256(
            f"0|header|{self._HEADER_TYPE}|{header_hash}|genesis"
        )
        links: list[dict[str, Any]] = [{
            "sequence": 0,
            "item_id": "header",
            "content_type": self._HEADER_TYPE,
            "content_hash": header_hash,
            "previous_hash": "genesis",
            "chain_hash": header_chain_hash,
        }]
        previous_hash = header_chain_hash

        for idx, result in enumerate(self.results):
            seq = idx + 1
            item_id = f"claim-{idx:04d}"
            content_type = "guardspine/rlm-docsync-claim"
            content = result.to_dict()
            content_json = json.dumps(content, sort_keys=True, separators=(",", ":"))
            content_hash = _sha256(content_json)
            chain_input = (
                f"{seq}|{item_id}|{content_type}|{content_hash}|{previous_hash}"
            )
            chain_hash = _sha256(chain_input)
            links.append({
                "sequence": seq,
                "item_id": item_id,
                "content_type": content_type,
                "content_hash": content_hash,
                "previous_hash": previous_hash,
                "chain_hash": chain_hash,
            })
            previous_hash = chain_hash

        concatenated = "".join(link["chain_hash"] for link in links)
        root_hash = _sha256(concatenated)
        self.immutability_proof = {"hash_chain": links, "root_hash": root_hash}
        self.hash_chain = [link["chain_hash"] for link in links]
        return self.hash_chain

    # ------------------------------------------------------------------
    # Serialization
    # ------------------------------------------------------------------

    def to_json(self, indent: int = 2) -> str:
        # Always rebuild so the serialized chain reflects the pack's current
        # fields (manifest_hash, sanitization, ...). build_hash_chain is
        # deterministic, so this is idempotent for an unmutated pack.
        self.build_hash_chain()
        # results[] is the single authoritative claim view; the legacy items[]
        # duplicate is no longer written (from_json still reads it for old packs).
        payload: dict[str, Any] = {
            "version": "0.2.1" if self.sanitization else "0.2.0",
            "manifest_hash": self.manifest_hash,
            "runner": self.runner,
            "runner_version": self.runner_version,
            "timestamp": self.timestamp,
            "immutability_proof": self.immutability_proof,
            "results": [r.to_dict() for r in self.results],
            "hash_chain": self.hash_chain,
        }
        if self.sanitization:
            payload["sanitization"] = self.sanitization
        return json.dumps(payload, indent=indent, sort_keys=False)

    @classmethod
    def from_json(cls, text: str) -> DocEvidencePack:
        data = json.loads(text)
        if data.get("results"):
            results = [ClaimResult.from_dict(r) for r in data.get("results", [])]
        else:
            # v0.2.x payload may only contain items; reconstruct results from item content.
            results = []
            for item in data.get("items", []):
                content = item.get("content", {})
                if isinstance(content, dict):
                    results.append(ClaimResult.from_dict(content))
        pack = cls(
            manifest_hash=data["manifest_hash"],
            runner=data.get("runner", "rlm-docsync"),
            runner_version=data.get("runner_version", "0.2.0"),
            timestamp=data.get("timestamp", ""),
            results=results,
            hash_chain=data.get("hash_chain", []),
            immutability_proof=data.get("immutability_proof", {}),
            sanitization=data.get("sanitization"),
        )
        if not pack.hash_chain and pack.immutability_proof.get("hash_chain"):
            pack.hash_chain = [
                link.get("chain_hash", "")
                for link in pack.immutability_proof.get("hash_chain", [])
            ]
        return pack

    # ------------------------------------------------------------------
    # Verification
    # ------------------------------------------------------------------

    def verify(self) -> tuple[bool, str]:
        """Verify the hash chain integrity.

        Returns (True, "ok") on success or (False, reason) on failure.
        """
        proof_chain = (
            self.immutability_proof.get("hash_chain", [])
            if self.immutability_proof else []
        )
        if proof_chain and proof_chain[0].get("content_type") == self._HEADER_TYPE:
            return self._verify_with_header(proof_chain)

        if not self.hash_chain:
            if self.immutability_proof.get("hash_chain"):
                self.hash_chain = [
                    str(link.get("chain_hash", ""))
                    for link in self.immutability_proof.get("hash_chain", [])
                ]
            # Accept empty packs as valid; they serialize to an empty chain.
            if not self.results:
                return True, "ok"
            if not self.hash_chain:
                return False, "missing hash_chain for non-empty evidence pack"

        if len(self.hash_chain) != len(self.results):
            return False, (
                f"chain length ({len(self.hash_chain)}) != "
                f"results length ({len(self.results)})"
            )
        prev = "genesis"
        recomputed_links: list[dict[str, Any]] = []
        for i, result in enumerate(self.results):
            content = result.to_dict()
            content_json = json.dumps(content, sort_keys=True, separators=(",", ":"))
            item_id = f"claim-{i:04d}"
            content_type = "guardspine/rlm-docsync-claim"
            content_hash = _sha256(content_json)
            expected = _sha256(f"{i}|{item_id}|{content_type}|{content_hash}|{prev}")
            if i >= len(self.hash_chain):
                return False, f"chain too short at index {i}"
            if self.hash_chain[i] != expected:
                return False, (
                    f"hash mismatch at index {i}: "
                    f"expected {expected}, got {self.hash_chain[i]}"
                )
            prev = expected
            recomputed_links.append({
                "sequence": i,
                "item_id": item_id,
                "content_type": content_type,
                "content_hash": content_hash,
                "previous_hash": (
                    "genesis" if i == 0 else recomputed_links[-1]["chain_hash"]
                ),
                "chain_hash": expected,
            })

        if self.immutability_proof:
            proof = self.immutability_proof
            chain = proof.get("hash_chain", [])
            if len(chain) != len(recomputed_links):
                return False, "immutability_proof hash_chain length mismatch"
            for idx, link in enumerate(chain):
                if link.get("chain_hash") != recomputed_links[idx]["chain_hash"]:
                    return False, f"immutability_proof mismatch at index {idx}"
            expected_root = _sha256("".join(link["chain_hash"] for link in recomputed_links))
            if proof.get("root_hash") != expected_root:
                return False, "immutability_proof root_hash mismatch"
        return True, "ok"

    @staticmethod
    def _link_matches(stored: dict[str, Any], expected: dict[str, Any]) -> bool:
        """A stored proof link must match every recomputed field, not just chain_hash.

        Guards against editing the descriptive sequence/item_id/content_type/
        content_hash/previous_hash fields while leaving chain_hash valid.
        """
        return all(stored.get(k) == v for k, v in expected.items())

    def _verify_with_header(
        self, chain: list[dict[str, Any]]
    ) -> tuple[bool, str]:
        """Verify a v0.2.0+ pack whose sequence-0 link chains the metadata."""
        if len(chain) != len(self.results) + 1:
            return False, (
                f"chain length ({len(chain)}) != results+header "
                f"({len(self.results) + 1})"
            )
        header_json = json.dumps(
            self._header_content(), sort_keys=True, separators=(",", ":")
        )
        header_hash = _sha256(header_json)
        header_chain_hash = _sha256(
            f"0|header|{self._HEADER_TYPE}|{header_hash}|genesis"
        )
        expected_header_link = {
            "sequence": 0,
            "item_id": "header",
            "content_type": self._HEADER_TYPE,
            "content_hash": header_hash,
            "previous_hash": "genesis",
            "chain_hash": header_chain_hash,
        }
        if not self._link_matches(chain[0], expected_header_link):
            return False, "header link mismatch (pack metadata tampered)"

        recomputed = [header_chain_hash]
        prev = header_chain_hash
        for idx, result in enumerate(self.results):
            seq = idx + 1
            content_json = json.dumps(
                result.to_dict(), sort_keys=True, separators=(",", ":")
            )
            item_id = f"claim-{idx:04d}"
            content_type = "guardspine/rlm-docsync-claim"
            content_hash = _sha256(content_json)
            expected = _sha256(
                f"{seq}|{item_id}|{content_type}|{content_hash}|{prev}"
            )
            expected_link = {
                "sequence": seq,
                "item_id": item_id,
                "content_type": content_type,
                "content_hash": content_hash,
                "previous_hash": prev,
                "chain_hash": expected,
            }
            if not self._link_matches(chain[seq], expected_link):
                return False, f"link mismatch at claim index {idx}"
            prev = expected
            recomputed.append(expected)

        if self.hash_chain and list(self.hash_chain) != recomputed:
            return False, "hash_chain view mismatch (tampered)"
        expected_root = _sha256("".join(recomputed))
        if self.immutability_proof.get("root_hash") != expected_root:
            return False, "immutability_proof root_hash mismatch"
        return True, "ok"

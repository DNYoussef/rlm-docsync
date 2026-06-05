"""Phase 5 claim-control regressions."""

from dataclasses import replace
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from rlm_docsync.evidence import DocEvidencePack
from rlm_docsync.manifest import load_manifest_from_dict
from rlm_docsync.runner import NightlyRunner


def _manifest_for_mode(mode: str) -> dict[str, object]:
    return {
        "version": "1.0",
        "docs": [
            {
                "path": "docs/reality.md",
                "mode": mode,
                "claims": [
                    {
                        "id": "P5-RLM-002",
                        "text": "Reality-first claim has live evidence",
                        "evidence": [
                            {
                                "type": "code",
                                "pattern": "LIVE_MARKER",
                                "scope": "src/",
                            }
                        ],
                    }
                ],
            }
        ],
    }


def test_reality_first_mode_fails_closed_before_pack_creation(tmp_path: Path):
    repo = tmp_path / "repo"
    src = repo / "src"
    src.mkdir(parents=True)
    (src / "app.py").write_text("LIVE_MARKER = True\n", encoding="utf-8")

    runner = NightlyRunner(repo)

    with pytest.raises(NotImplementedError, match="reality-first mode is not implemented"):
        runner.run(load_manifest_from_dict(_manifest_for_mode("reality-first")))


def test_spec_first_still_produces_evidence_pack(tmp_path: Path):
    repo = tmp_path / "repo"
    src = repo / "src"
    src.mkdir(parents=True)
    (src / "app.py").write_text("LIVE_MARKER = True\n", encoding="utf-8")

    runner = NightlyRunner(repo)
    packs = runner.run(load_manifest_from_dict(_manifest_for_mode("spec-first")))

    assert len(packs) == 1
    assert packs[0].results[0].status.value == "pass"


def test_shipped_example_evidence_pack_verifies_and_tamper_fails():
    pack_path = (
        Path(__file__).resolve().parent.parent
        / "examples"
        / "example-evidence-pack.json"
    )

    pack = DocEvidencePack.from_json(pack_path.read_text(encoding="utf-8"))

    ok, message = pack.verify()
    assert ok, message
    assert message == "ok"
    assert pack.hash_chain
    assert pack.immutability_proof.get("hash_chain")

    pack.results[0] = replace(pack.results[0], message="tampered after sealing")
    ok, message = pack.verify()

    assert not ok
    assert "mismatch" in message

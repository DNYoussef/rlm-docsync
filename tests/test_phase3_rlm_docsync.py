"""Phase 3 regressions for rlm-docsync correctness fixes."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tomllib
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from rlm_docsync.adapters.code import CodeAdapter
from rlm_docsync.claims import ClaimResult, ClaimStatus, EvidenceRef
from rlm_docsync.evidence import DocEvidencePack


def _pack_with_chain() -> DocEvidencePack:
    pack = DocEvidencePack(
        manifest_hash="manifest",
        results=[
            ClaimResult(
                claim_id="A-001",
                claim_text="Claim A",
                status=ClaimStatus.PASS,
                evidence=[
                    EvidenceRef(
                        source_type="code",
                        path="src/example.py",
                        line=1,
                        snippet="def claim_a(): ...",
                        matched=True,
                    )
                ],
                message="ok",
            )
        ],
    )
    pack.build_hash_chain()
    return pack


def test_verify_rejects_nonempty_pack_without_original_chain_material():
    raw = json.loads(_pack_with_chain().to_json())
    raw["results"][0]["message"] = "tampered after sealing"
    raw.pop("hash_chain")
    raw.pop("immutability_proof")

    restored = DocEvidencePack.from_json(json.dumps(raw))
    ok, message = restored.verify()

    assert ok is False
    assert "missing hash_chain" in message


def test_verify_records_previous_hash_with_explicit_branch():
    pack = _pack_with_chain()
    ok, message = pack.verify()

    assert ok is True, message
    links = pack.immutability_proof["hash_chain"]
    assert links[0]["previous_hash"] == "genesis"


def test_code_adapter_runs_ast_search_even_when_regex_finds_refs(tmp_path):
    source = tmp_path / "sample.py"
    source.write_text(
        "\n".join(
            [
                "target_func",
                "",
                "def target_func():",
                "    return True",
            ]
        ),
        encoding="utf-8",
    )

    refs = CodeAdapter(tmp_path).search(r"^target_func$")

    assert any(ref.snippet == "target_func" for ref in refs)
    assert any(ref.snippet == "def/class target_func" for ref in refs)


def test_claim_result_is_frozen_and_not_mutated_after_construction():
    result = ClaimResult(claim_id="C-001", claim_text="original")

    with pytest.raises(FrozenInstanceError):
        result.claim_text = "mutated"


def test_installed_entry_point_targets_real_rlm_docsync_package(tmp_path):
    root = Path(__file__).resolve().parent.parent
    pyproject = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))

    assert pyproject["project"]["scripts"]["docsync"] == "rlm_docsync.cli:main"
    package_find = pyproject["tool"]["setuptools"]["packages"]["find"]
    assert package_find["where"] == ["src"]
    assert package_find["include"] == ["rlm_docsync*"]

    env = os.environ.copy()
    env["PYTHONPATH"] = str(root / "src")
    completed = subprocess.run(
        [
            sys.executable,
            "-c",
            "from rlm_docsync.cli import main; main(['--help'])",
        ],
        cwd=tmp_path,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )

    assert completed.returncode == 0
    assert "docsync" in completed.stdout

"""Regression tests for the Codex audit findings (2a proof-link fields, 6 run containment)."""
import json

from rlm_docsync.claims import ClaimResult, ClaimStatus
from rlm_docsync.evidence import DocEvidencePack
from rlm_docsync.manifest import DocManifest, DocEntry, ClaimEntry, EvidenceSpec
from rlm_docsync.runner import NightlyRunner


def _sealed_pack():
    r = ClaimResult(claim_id="A-1", claim_text="c", status=ClaimStatus.PASS)
    p = DocEvidencePack(manifest_hash="abc123", results=[r])
    return json.loads(p.to_json())


def test_tampering_proof_link_content_hash_breaks_verify():
    d = _sealed_pack()
    # Edit a descriptive field of a proof link, leaving chain_hash valid.
    d["immutability_proof"]["hash_chain"][0]["content_hash"] = "deadbeef"
    ok, _ = DocEvidencePack.from_json(json.dumps(d)).verify()
    assert ok is False


def test_tampering_proof_link_sequence_breaks_verify():
    d = _sealed_pack()
    d["immutability_proof"]["hash_chain"][1]["sequence"] = 99
    ok, _ = DocEvidencePack.from_json(json.dumps(d)).verify()
    assert ok is False


def test_bad_scope_fails_claim_but_run_completes(tmp_path):
    """A scope-escaping claim must FAIL the claim, not abort the whole run."""
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    m = DocManifest(version="1.0", docs=[DocEntry(path="d.md", mode="spec-first", claims=[
        ClaimEntry(id="ESC-1", text="escape", evidence=[
            EvidenceSpec(type="markdown", pattern="x", scope="../outside")]),
        ClaimEntry(id="OK-1", text="ok", evidence=[
            EvidenceSpec(type="code", pattern="x = 1", scope="")]),
    ])])
    packs = NightlyRunner(repo_root=str(tmp_path), manifest_text="{}").run(m)
    assert len(packs) == 1  # run did not abort
    by_id = {r.claim_id: r for r in packs[0].results}
    assert by_id["ESC-1"].status == ClaimStatus.FAIL
    assert "rejected" in by_id["ESC-1"].message
    assert by_id["OK-1"].status == ClaimStatus.PASS

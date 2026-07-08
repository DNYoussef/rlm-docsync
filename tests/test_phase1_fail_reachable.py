from rlm_docsync.manifest import DocManifest, DocEntry, ClaimEntry, EvidenceSpec
from rlm_docsync.runner import NightlyRunner
from rlm_docsync.claims import ClaimStatus


def _run(tmp_path, spec):
    (tmp_path / "app.py").write_text("def real():\n    return 1\n", encoding="utf-8")
    m = DocManifest(version="1.0", docs=[DocEntry(path="d.md", mode="spec-first",
        claims=[ClaimEntry(id="X-1", text="c", evidence=[spec])])])
    return NightlyRunner(repo_root=str(tmp_path), manifest_text="{}").run(m)[0].results[0]


def test_unbacked_claim_fails(tmp_path):
    r = _run(tmp_path, EvidenceSpec(type="code", pattern="ZZZ_NO_MATCH_ZZZ", scope=""))
    assert r.status == ClaimStatus.FAIL
    assert r.message == "no matching evidence found"


def test_unsupported_spec_type_skips(tmp_path):
    r = _run(tmp_path, EvidenceSpec(type="sql", pattern="x", scope=""))
    assert r.status == ClaimStatus.SKIP
    assert "unsupported" in r.message

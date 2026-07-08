import json
from rlm_docsync.claims import ClaimResult, ClaimStatus
from rlm_docsync.evidence import DocEvidencePack


def _pack():
    r = ClaimResult(claim_id="A-1", claim_text="c", status=ClaimStatus.PASS)
    p = DocEvidencePack(manifest_hash="abc123", results=[r])
    p.build_hash_chain()
    return p


def test_tampering_manifest_hash_breaks_verify():
    p = _pack()
    d = json.loads(p.to_json())
    d["manifest_hash"] = "TAMPERED_00000000"
    ok, _ = DocEvidencePack.from_json(json.dumps(d)).verify()
    assert ok is False


def test_legacy_pack_without_header_still_verifies():
    import pathlib
    raw = pathlib.Path("examples/example-evidence-pack.json").read_text(encoding="utf-8")
    assert DocEvidencePack.from_json(raw).verify()[0] is True

"""End-to-end CLI coverage: happy path, fail path, error path, verify."""
import json

from rlm_docsync.cli import main


def _manifest(tmp_path, pattern):
    (tmp_path / "app.py").write_text('x = "CLI_MARK_1a2b"\n', encoding="utf-8")
    man = tmp_path / "m.json"
    man.write_text(json.dumps({
        "version": "1.0",
        "docs": [{"path": "d.md", "mode": "spec-first", "claims": [
            {"id": "C-1", "text": "t", "evidence": [
                {"type": "code", "pattern": pattern, "scope": ""}]}]}],
    }), encoding="utf-8")
    return man


def test_run_happy_path_exit_0(tmp_path):
    man = _manifest(tmp_path, "CLI_MARK_1a2b")
    rc = main(["run", "--manifest", str(man), "--repo", str(tmp_path), "--output", str(tmp_path / "out")])
    assert rc == 0
    assert list((tmp_path / "out").glob("evidence-pack-*.json"))


def test_run_unbacked_claim_exit_1(tmp_path):
    man = _manifest(tmp_path, "NOPE_NO_MATCH_ZZZ")
    rc = main(["run", "--manifest", str(man), "--repo", str(tmp_path), "--output", str(tmp_path / "out")])
    assert rc == 1
    # pack is still written before the non-zero exit (downstream reads it)
    assert list((tmp_path / "out").glob("evidence-pack-*.json"))


def test_run_missing_manifest_exit_1(tmp_path):
    rc = main(["run", "--manifest", str(tmp_path / "nope.json"), "--repo", str(tmp_path)])
    assert rc == 1


def test_verify_shipped_pack_exit_0():
    rc = main(["verify", "--pack", "examples/example-evidence-pack.json"])
    assert rc == 0

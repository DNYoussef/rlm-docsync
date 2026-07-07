import sys
from rlm_docsync.cli import main


def test_yaml_manifest_runs_without_pyyaml(tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "yaml", None)   # simulate PyYAML absent
    repo = tmp_path / "repo"; repo.mkdir()
    (repo / "app.py").write_text('x = "YAML_CANARY_MARKER_5b1a"\n', encoding="utf-8")
    man = tmp_path / "m.yaml"
    man.write_text(
        'version: "1.0"\n'
        'docs:\n'
        '  - path: d.md\n'
        '    mode: spec-first\n'
        '    claims:\n'
        '      - id: Y-1\n'
        '        text: "m"\n'
        '        evidence:\n'
        '          - type: code\n'
        '            pattern: "YAML_CANARY_MARKER_5b1a"\n'
        '            scope: ""\n', encoding="utf-8")
    rc = main(["run", "--manifest", str(man), "--repo", str(repo), "--output", str(tmp_path / "out")])
    assert rc == 0
    assert list((tmp_path / "out").glob("evidence-pack-*.json"))

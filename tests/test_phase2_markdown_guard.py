import pytest
from rlm_docsync.adapters.markdown import MarkdownAdapter


def test_scope_escape_rejected(tmp_path):
    repo = tmp_path / "repo"; repo.mkdir()
    outside = tmp_path / "outside"; outside.mkdir()
    (outside / "leak.md").write_text("SECRET_LEAK_TOKEN_7c3d\n", encoding="utf-8")
    with pytest.raises(ValueError):
        MarkdownAdapter(repo).search("SECRET_LEAK_TOKEN_7c3d", scope="../outside")


def test_overlong_pattern_rejected(tmp_path):
    repo = tmp_path / "repo"; repo.mkdir()
    (repo / "d.md").write_text("hi\n", encoding="utf-8")
    with pytest.raises(ValueError):
        MarkdownAdapter(repo).search("a" * 2000, scope="")

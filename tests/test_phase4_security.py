"""Phase 4 security regression tests."""

import json
import os
import stat
import sys
import time
from types import SimpleNamespace
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from rlm_docsync.adapters.code import CodeAdapter
from rlm_docsync.manifest import load_manifest_from_dict
from rlm_docsync.runner import NightlyRunner
from rlm_docsync.sanitization import PIIShieldSanitizer


def _manifest() -> dict[str, object]:
    return {
        "version": "1.0",
        "docs": [
            {
                "path": "docs/arch.md",
                "mode": "spec-first",
                "claims": [
                    {
                        "id": "SEC-001",
                        "text": "Code contains marker",
                        "evidence": [
                            {
                                "type": "code",
                                "pattern": "SAFE_MARKER",
                                "scope": "src/",
                            }
                        ],
                    }
                ],
            }
        ],
    }


def test_code_adapter_rejects_relative_scope_escape(tmp_path: Path):
    repo = tmp_path / "repo"
    outside = tmp_path / "outside"
    (repo / "src").mkdir(parents=True)
    outside.mkdir()
    (repo / "src" / "app.py").write_text("SAFE_MARKER = True\n", encoding="utf-8")
    (outside / "secret.py").write_text("SAFE_MARKER = 'outside'\n", encoding="utf-8")

    adapter = CodeAdapter(repo)

    with pytest.raises(ValueError, match="escapes repo_root"):
        adapter.search("SAFE_MARKER", "../outside")


def test_code_adapter_rejects_absolute_scope_escape(tmp_path: Path):
    repo = tmp_path / "repo"
    outside = tmp_path / "outside"
    repo.mkdir()
    outside.mkdir()
    (outside / "secret.py").write_text("SAFE_MARKER = 'outside'\n", encoding="utf-8")

    adapter = CodeAdapter(repo)

    with pytest.raises(ValueError, match="escapes repo_root"):
        adapter.search("SAFE_MARKER", str(outside))


def test_code_adapter_does_not_follow_symlink_directory_cycles(tmp_path: Path):
    repo = tmp_path / "repo"
    src = repo / "src"
    src.mkdir(parents=True)
    (src / "app.py").write_text("SAFE_MARKER = True\n", encoding="utf-8")

    try:
        os.symlink(repo, src / "loop", target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"directory symlinks unavailable on this platform: {exc}")

    refs = CodeAdapter(repo).search("SAFE_MARKER", "src")

    assert [ref.path for ref in refs] == ["src/app.py"]


def test_code_adapter_skips_symlink_directory_entries_without_following(monkeypatch, tmp_path: Path):
    repo = tmp_path / "repo"
    src = repo / "src"
    src.mkdir(parents=True)
    app_file = src / "app.py"
    app_file.write_text("SAFE_MARKER = True\n", encoding="utf-8")
    loop_path = src / "loop"

    class _FakeEntry:
        def __init__(self, path: Path, mode: int):
            self.path = str(path)
            self._stat = SimpleNamespace(st_mode=mode, st_dev=1, st_ino=hash(path))

        def stat(self, *, follow_symlinks: bool = True):
            assert follow_symlinks is False
            return self._stat

    class _FakeScandir:
        def __init__(self, entries):
            self._entries = entries

        def __enter__(self):
            return iter(self._entries)

        def __exit__(self, exc_type, exc, tb):
            return False

    def fake_scandir(path):
        if Path(path) == src:
            return _FakeScandir([
                _FakeEntry(app_file, stat.S_IFREG),
                _FakeEntry(loop_path, stat.S_IFLNK),
            ])
        raise AssertionError(f"walker followed a symlink directory: {path}")

    monkeypatch.setattr(os, "scandir", fake_scandir)

    assert list(CodeAdapter(repo)._iter_code_files(src)) == [app_file]


def test_code_adapter_rejects_redos_pattern_without_changing_safe_regex_semantics(tmp_path: Path):
    repo = tmp_path / "repo"
    src = repo / "src"
    src.mkdir(parents=True)
    (src / "app.py").write_text(
        "SAFE_MARKER = True\n"
        "SAFE_VALUE = True\n"
        "unsafe = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaX'\n",
        encoding="utf-8",
    )
    adapter = CodeAdapter(repo)

    safe_refs = adapter.search(r"SAFE_(MARKER|VALUE)", "src")

    assert [ref.line for ref in safe_refs] == [1, 2]
    started = time.perf_counter()
    with pytest.raises(ValueError, match="unsafe regex"):
        adapter.search(r"^(a+)+$", "src")
    assert time.perf_counter() - started < 0.2


def test_code_adapter_rejects_overlong_patterns_instead_of_truncating(tmp_path: Path):
    repo = tmp_path / "repo"
    src = repo / "src"
    src.mkdir(parents=True)
    (src / "app.py").write_text("SAFE_MARKER = True\n", encoding="utf-8")

    with pytest.raises(ValueError, match="too long"):
        CodeAdapter(repo).search("SAFE_MARKER" + ("x" * 1001), "src")


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://127.0.0.1:8080/sanitize",
        "http://169.254.169.254/latest",
        "http://localhost:8080/sanitize",
        "http://[::1]:8080/sanitize",
        "https://metadata.google.internal/sanitize",
    ],
)
def test_pii_shield_rejects_private_endpoint_hosts(endpoint: str):
    with pytest.raises(ValueError, match="private/internal"):
        PIIShieldSanitizer(endpoint=endpoint)


class _RaisingCustomSanitizer:
    def sanitize_text(self, text: str, request: dict[str, object]) -> dict[str, object]:
        raise RuntimeError("custom sanitizer failed")


def test_runner_custom_sanitizer_without_policy_fails_closed(tmp_path: Path):
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "app.py").write_text("SAFE_MARKER = True\n", encoding="utf-8")

    manifest_dict = _manifest()
    runner = NightlyRunner(
        repo_root=repo,
        manifest_text=json.dumps(manifest_dict),
        sanitizer=_RaisingCustomSanitizer(),
    )

    with pytest.raises(RuntimeError, match="custom sanitizer failed"):
        runner.run(load_manifest_from_dict(manifest_dict))

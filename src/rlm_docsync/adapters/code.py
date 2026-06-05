"""Code adapter: AST + grep for evidence in source files.

Side effects:
    Reads files from the filesystem under the configured ``repo_root``.
    All I/O is read-only; no files are modified.
"""

from __future__ import annotations

import ast
import os
import re
import stat
from pathlib import Path

from ..claims import EvidenceRef

_CODE_EXTENSIONS = {".py", ".js", ".ts", ".go", ".rs", ".java", ".c", ".h", ".cpp"}

#: Reject regex patterns longer than this instead of truncating them. Truncation
#: changes search semantics and can still leave a catastrophic prefix alive.
_MAX_PATTERN_LEN = 1000
_REPEAT_TOKEN_RE = re.compile(r"(?:[+*]|\{\d+(?:,\d*)?\})")
_NESTED_REPEAT_RE = re.compile(
    r"\((?:\?:|\?P<[^>]+>)?(?:\\.|[^()])*"
    r"(?:[+*]|\{\d+(?:,\d*)?\})(?:\\.|[^()])*\)"
    r"\s*(?:[+*]|\{\d+(?:,\d*)?\})"
)


def _compile_search_pattern(pattern: str) -> re.Pattern:
    """Compile a user search pattern without ReDoS-prone fallback behavior."""
    if len(pattern) > _MAX_PATTERN_LEN:
        raise ValueError(f"regex pattern too long: max {_MAX_PATTERN_LEN} characters")
    if _looks_catastrophic(pattern):
        raise ValueError("unsafe regex pattern: nested quantifiers are not allowed")
    try:
        return re.compile(pattern)
    except re.error:
        # Preserve the existing invalid-regex behavior: invalid patterns are
        # treated as literals rather than rejected.
        return re.compile(re.escape(pattern))


def _looks_catastrophic(pattern: str) -> bool:
    """Detect the nested-repeat shape behind common catastrophic backtracking."""
    if not _REPEAT_TOKEN_RE.search(pattern):
        return False
    return bool(_NESTED_REPEAT_RE.search(pattern))


class CodeAdapter:
    """Search source code files for evidence patterns."""

    def __init__(self, repo_root: Path) -> None:
        self.repo_root = Path(repo_root).resolve()

    def search(self, pattern: str, scope: str = "") -> list[EvidenceRef]:
        """Search code files matching *pattern* under *scope*.

        Uses regex grep across all recognized source files.  For Python
        files, also attempts basic AST inspection for function/class
        names matching the pattern.
        """
        search_root = self._resolve_scope(scope)
        if not search_root.exists():
            return []

        refs: list[EvidenceRef] = []
        compiled = _compile_search_pattern(pattern)

        for fpath in self._iter_code_files(search_root):
            rel = self._relative_path(fpath)
            if rel is None:
                continue
            try:
                lines = fpath.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
            for i, line in enumerate(lines, start=1):
                if compiled.search(line):
                    snippet = line.strip()[:120]
                    refs.append(EvidenceRef(
                        source_type="code",
                        path=rel,
                        line=i,
                        snippet=snippet,
                        matched=True,
                    ))

        # Also try AST for Python files (function/class name matching).
        refs.extend(self._ast_search(search_root, compiled))

        return refs

    def _resolve_scope(self, scope: str) -> Path:
        """Resolve a manifest scope and reject paths outside repo_root."""
        candidate = Path(scope) if scope else self.repo_root
        if not candidate.is_absolute():
            candidate = self.repo_root / candidate
        resolved = candidate.resolve(strict=False)
        try:
            resolved.relative_to(self.repo_root)
        except ValueError as exc:
            raise ValueError(f"manifest scope escapes repo_root: {scope!r}") from exc
        return resolved

    def _relative_path(self, fpath: Path) -> str | None:
        resolved = fpath.resolve(strict=False)
        try:
            return str(resolved.relative_to(self.repo_root)).replace("\\", "/")
        except ValueError:
            return None

    def _iter_code_files(self, root: Path):
        """Yield code files under *root* (filesystem read, no writes)."""
        try:
            root_stat = root.stat(follow_symlinks=False)
        except OSError:
            return

        if stat.S_ISREG(root_stat.st_mode):
            if root.suffix in _CODE_EXTENSIONS:
                yield root
            return

        if not stat.S_ISDIR(root_stat.st_mode):
            return

        seen_dirs: set[tuple[int, int]] = set()
        stack = [root]
        while stack:
            current = stack.pop()
            try:
                current_stat = current.stat(follow_symlinks=False)
            except OSError:
                continue
            dir_id = (current_stat.st_dev, current_stat.st_ino)
            if dir_id in seen_dirs:
                continue
            seen_dirs.add(dir_id)

            try:
                with os.scandir(current) as entries:
                    for entry in entries:
                        try:
                            entry_stat = entry.stat(follow_symlinks=False)
                        except OSError:
                            continue
                        entry_path = Path(entry.path)
                        if stat.S_ISDIR(entry_stat.st_mode):
                            stack.append(entry_path)
                        elif stat.S_ISREG(entry_stat.st_mode) and entry_path.suffix in _CODE_EXTENSIONS:
                            yield entry_path
            except OSError:
                continue

    def _ast_search(self, root: Path, compiled: re.Pattern) -> list[EvidenceRef]:
        """Search Python AST for matching function/class names."""
        refs: list[EvidenceRef] = []
        for fpath in self._iter_code_files(root):
            if fpath.suffix != ".py":
                continue
            try:
                source = fpath.read_text(encoding="utf-8", errors="replace")
                tree = ast.parse(source, filename=str(fpath))
            except (OSError, SyntaxError):
                continue
            rel = self._relative_path(fpath)
            if rel is None:
                continue
            for node in ast.walk(tree):
                name = getattr(node, "name", None)
                if name and compiled.search(name):
                    refs.append(EvidenceRef(
                        source_type="code",
                        path=rel,
                        line=getattr(node, "lineno", 0),
                        snippet=f"def/class {name}",
                        matched=True,
                    ))
        return refs

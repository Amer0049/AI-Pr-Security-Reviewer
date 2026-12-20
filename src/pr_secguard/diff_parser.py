"""Minimal unified-diff parser.

Extracts, for every file touched by a pull request, the line numbers that were
*added or modified* on the new side of the diff, plus the hunk text for context.
Only the Python standard library is used.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$")


@dataclass
class Hunk:
    old_start: int
    new_start: int
    header: str = ""
    lines: list[str] = field(default_factory=list)


@dataclass
class FileDiff:
    path: str
    old_path: str | None = None
    is_new: bool = False
    is_deleted: bool = False
    added_lines: dict[int, str] = field(default_factory=dict)
    new_lines: dict[int, str] = field(default_factory=dict)
    hunks: list[Hunk] = field(default_factory=list)

    def context(self, line: int, radius: int = 3) -> str:
        """Return numbered source lines around ``line`` from the new side."""
        out = []
        for n in range(max(1, line - radius), line + radius + 1):
            if n in self.new_lines:
                marker = "+" if n in self.added_lines else " "
                out.append(f"{marker}{n:>5} | {self.new_lines[n]}")
        return "\n".join(out)


def _strip_prefix(path: str) -> str:
    path = path.strip()
    if "\t" in path:
        path = path.split("\t", 1)[0]
    if path.startswith(("a/", "b/")):
        path = path[2:]
    return path


def parse_diff(text: str) -> dict[str, FileDiff]:
    """Parse a unified git diff into ``{path: FileDiff}``."""
    files: dict[str, FileDiff] = {}
    current: FileDiff | None = None
    hunk: Hunk | None = None
    new_no = 0
    pending_old: str | None = None
    in_hunk = False

    for raw in text.splitlines():
        if raw.startswith("diff --git "):
            current, hunk, in_hunk, pending_old = None, None, False, None
            continue

        if not in_hunk and raw.startswith("--- "):
            pending_old = raw[4:].strip()
            continue

        if not in_hunk and raw.startswith("+++ "):
            new_path = raw[4:].strip()
            old_path = pending_old
            if new_path == "/dev/null":
                path = _strip_prefix(old_path or "")
                current = FileDiff(path=path, old_path=path, is_deleted=True)
            else:
                path = _strip_prefix(new_path)
                is_new = old_path == "/dev/null"
                current = FileDiff(
                    path=path,
                    old_path=None if is_new or not old_path else _strip_prefix(old_path),
                    is_new=is_new,
                )
            if path:
                files[path] = current
            continue

        m = _HUNK_RE.match(raw)
        if m and current is not None:
            new_no = int(m.group(3))
            hunk = Hunk(old_start=int(m.group(1)), new_start=new_no, header=m.group(5).strip())
            current.hunks.append(hunk)
            in_hunk = True
            continue

        if not in_hunk or current is None or hunk is None:
            continue

        if raw.startswith("\\"):  # "\ No newline at end of file"
            continue
        if raw.startswith("+"):
            content = raw[1:]
            current.added_lines[new_no] = content
            current.new_lines[new_no] = content
            hunk.lines.append(raw)
            new_no += 1
        elif raw.startswith("-"):
            hunk.lines.append(raw)
        elif raw.startswith(" ") or raw == "":
            content = raw[1:] if raw else ""
            current.new_lines[new_no] = content
            hunk.lines.append(raw)
            new_no += 1
        else:
            # Left the hunk (e.g. next file header without "diff --git").
            in_hunk = False

    return {p: f for p, f in files.items() if not f.is_deleted}


def normalize_path(path: str) -> str:
    """Normalize scanner paths so they can be compared with diff paths."""
    path = (path or "").strip().replace("\\", "/")
    if path.startswith("file://"):
        path = path[len("file://"):]
    while path.startswith("./"):
        path = path[2:]
    return path.lstrip("/")

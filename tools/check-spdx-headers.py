#!/usr/bin/env python3
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
"""Verify that tracked source and script files carry the standard two-line SPDX header.

Usage:
  python3 -B check-spdx-headers.py            # check all tracked files
  python3 -B check-spdx-headers.py --staged   # check staged files (pre-commit)
"""

import pathlib
import re
import subprocess
import sys

SLASH_EXTS = (
    ".kt", ".kts", ".rs", ".java", ".swift",
    ".c", ".h", ".cpp", ".hpp", ".m", ".mm",
    ".cs", ".js", ".ts", ".mjs", ".cjs", ".go",
)
HASH_EXTS = (".py", ".sh", ".rb", ".pl", ".nix")


def should_skip(rel: str) -> bool:
    parts = rel.split("/")
    if rel == "core" or rel.startswith("core/"):
        return True
    if "vendor" in parts:
        return True
    if "/tests/ui/" in ("/" + rel):
        return True
    return False


def comment_prefix(path: str) -> str | None:
    if path.endswith(SLASH_EXTS):
        return "//"
    if path.endswith(HASH_EXTS) or path.startswith(("git/hook/", ".githooks/", "githooks/", "Scripts/githooks/")):
        return "#"
    return None


def check_file(root: pathlib.Path, rel: str) -> str | None:
    if should_skip(rel):
        return None
    prefix = comment_prefix(rel)
    if prefix is None:
        return None
    full = root / rel
    if not full.is_file():
        return None
    lines = full.read_text(encoding="utf-8", errors="ignore").splitlines()
    head = "\n".join(lines[:10])
    if "Copyright" in head and "Petri Koistinen" not in head and "RefineID" not in head:
        return None
    idx = 1 if (lines and lines[0].startswith("#!")) else 0
    copyright_re = re.compile(rf"^{re.escape(prefix)} Copyright \d{{4}} Petri Koistinen$")
    spdx_line = f"{prefix} SPDX-License-Identifier: Apache-2.0"
    if len(lines) < idx + 2 or not copyright_re.match(lines[idx]) or lines[idx + 1] != spdx_line:
        return (
            f"{rel}: expected:\n"
            f"  {prefix} Copyright <YEAR> Petri Koistinen\n"
            f"  {spdx_line}"
        )
    return None


def main() -> int:
    root = pathlib.Path(
        subprocess.check_output(["git", "rev-parse", "--show-toplevel"], text=True).strip()
    )
    if len(sys.argv) >= 2 and sys.argv[1] == "--staged":
        out = subprocess.check_output(
            ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR"],
            text=True,
        )
    else:
        out = subprocess.check_output(["git", "ls-files"], text=True)
    paths = [line for line in out.splitlines() if line]
    failures = [err for rel in paths if (err := check_file(root, rel)) is not None]
    if failures:
        print("SPDX copyright header check failed:", file=sys.stderr)
        for err in failures:
            print(err, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

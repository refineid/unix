#!/usr/bin/env python3
# Copyright Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
"""Touched-files linter gate for RefineID repositories.

Inspects Git objects directly (never the working tree for commit/push/range)
so staged blobs, pushed commits, and CI pull requests cannot bypass checks.

Usage:
  python3 -B touched_files_gate.py commit
  python3 -B touched_files_gate.py --staged
  python3 -B touched_files_gate.py push [remote]
  python3 -B touched_files_gate.py range --base <oid> --head <oid>
  python3 -B touched_files_gate.py tree [--rev <rev>]
  python3 -B touched_files_gate.py
"""

from __future__ import annotations

import argparse
import os
import pathlib
import re
import subprocess
import sys
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from typing import Literal

NUL = b"\x00"
LEGACY_YEAR = "2026"
REGULAR_MODES = frozenset({"100644", "100755"})
OID_RE = re.compile(r"^[0-9a-f]{40}$|^[0-9a-f]{64}$")
BOT_AUTHOR_EMAILS = frozenset(
    {
        "49699333+dependabot[bot]@users.noreply.github.com",
    }
)
CONTROLLER_BOT_EMAILS = frozenset(
    {
        "368564779+refineid-dependabot-automerge[bot]@users.noreply.github.com",
    }
)
BOT_COMMITTER_EMAILS = BOT_AUTHOR_EMAILS | frozenset(
    {
        "noreply@github.com",
    }
)
CONTROLLER_MERGE_COMMITTER_EMAILS = CONTROLLER_BOT_EMAILS | frozenset(
    {
        "noreply@github.com",
    }
)
CONTROLLER_MERGE_SUBJECT_RE = re.compile(r"^Merge branch '[^']+' into dependabot/")

SLASH_EXTS = (
    ".kt",
    ".kts",
    ".rs",
    ".java",
    ".swift",
    ".c",
    ".h",
    ".cpp",
    ".hpp",
    ".m",
    ".mm",
    ".cs",
    ".js",
    ".ts",
    ".mjs",
    ".cjs",
    ".go",
)
HASH_EXTS = (".py", ".sh", ".rb", ".pl", ".nix")
HOOK_PREFIXES = ("git/hook/", ".githooks/", "githooks/", "Scripts/githooks/")

DATED_COPYRIGHT_RE = re.compile(
    r"(?i)\bcopyright(?::|[ \t]*(?:\(c\)|©))?[ \t\"'`*:]*"
    r"(?P<year>\d{4}(?:[ \t]*-[ \t]*\d{4})?)[ \t]+petri[ \t]+koistinen\b"
)
OWNER_NAME_RE = re.compile(r"(?i)petri[ \t]+koistinen|refineid")

Scope = Literal["touched", "tree"]


@dataclass(frozen=True)
class FileContext:
    path: str
    mode: str
    data: bytes
    text: str | None
    lines: tuple[str, ...]
    scope: Scope
    label: str | None = None


CheckFn = Callable[[FileContext], list[str]]


class BlobReader:
    """Read Git blobs in batch via a single `git cat-file --batch` process."""

    def __init__(self, repo: pathlib.Path) -> None:
        self._repo = repo
        self._proc: subprocess.Popen[bytes] | None = None

    def __enter__(self) -> BlobReader:
        self._proc = subprocess.Popen(
            ["git", "cat-file", "--batch"],
            cwd=self._repo,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        )
        return self

    def __exit__(self, *_exc: object) -> None:
        if self._proc is None:
            return
        if self._proc.stdin is not None:
            self._proc.stdin.close()
        if self._proc.stdout is not None:
            self._proc.stdout.close()
        self._proc.wait()
        self._proc = None

    def read(self, oid: str) -> bytes:
        assert self._proc is not None
        assert self._proc.stdin is not None
        assert self._proc.stdout is not None
        self._proc.stdin.write(oid.encode("ascii") + b"\n")
        self._proc.stdin.flush()
        header = self._proc.stdout.readline()
        if not header:
            raise RuntimeError(f"git cat-file --batch ended unexpectedly for {oid}")
        parts = header.decode("ascii").strip().split()
        if len(parts) < 3 or parts[1] != "blob":
            raise RuntimeError(f"expected blob for {oid}, got: {header!r}")
        size = int(parts[2])
        data = self._proc.stdout.read(size)
        if len(data) != size:
            raise RuntimeError(f"short read for blob {oid}: {len(data)} != {size}")
        newline = self._proc.stdout.read(1)
        if newline != b"\n":
            raise RuntimeError(f"missing trailing newline after blob {oid}")
        return data


def git_bytes(repo: pathlib.Path, *args: str) -> bytes:
    return subprocess.check_output(["git", *args], cwd=repo)


def git_text(repo: pathlib.Path, *args: str) -> str:
    return git_bytes(repo, *args).decode("utf-8").strip()


def git_ok(repo: pathlib.Path, *args: str) -> bool:
    return (
        subprocess.run(
            ["git", *args],
            cwd=repo,
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ).returncode
        == 0
    )


def is_zero_oid(oid: str) -> bool:
    return bool(OID_RE.fullmatch(oid)) and set(oid) == {"0"}


def empty_tree_oid(repo: pathlib.Path) -> str:
    return subprocess.check_output(
        ["git", "hash-object", "-t", "tree", "/dev/null"],
        cwd=repo,
        text=True,
    ).strip()


def should_skip_common(rel: str) -> bool:
    parts = rel.split("/")
    if rel == "core" or rel.startswith("core/"):
        return True
    if "vendor" in parts:
        return True
    return "/tests/ui/" in ("/" + rel)


def comment_prefix(rel: str) -> str | None:
    if rel.endswith(".md"):
        return None
    if rel.endswith(SLASH_EXTS):
        return "//"
    if rel.endswith(HASH_EXTS) or rel.startswith(HOOK_PREFIXES):
        return "#"
    return None


def make_context(
    path: str,
    mode: str,
    data: bytes,
    scope: Scope,
    label: str | None = None,
) -> FileContext:
    if b"\x00" in data:
        return FileContext(path, mode, data, None, (), scope, label)
    text = data.decode("utf-8", errors="replace")
    return FileContext(path, mode, data, text, tuple(text.splitlines()), scope, label)


def _format_loc(ctx: FileContext, line_no: int | None = None) -> str:
    prefix = f"{ctx.label}: " if ctx.label else ""
    if line_no is None:
        return f"{prefix}{ctx.path}"
    return f"{prefix}{ctx.path}:{line_no}"


def _spdx_header_line_index(lines: tuple[str, ...]) -> int:
    return 1 if (lines and lines[0].startswith("#!")) else 0


def check_spdx_source_header(ctx: FileContext) -> list[str]:
    if should_skip_common(ctx.path):
        return []
    prefix = comment_prefix(ctx.path)
    if prefix is None:
        return []
    if ctx.text is None:
        return [
            f"{_format_loc(ctx)}: source/script file contains NUL byte; expected UTF-8 text"
        ]
    head = "\n".join(ctx.lines[:10])
    head_ignored = "\n".join(
        ctx.data.decode("utf-8", errors="ignore").splitlines()[:10]
    )
    if ("Copyright" in head or "Copyright" in head_ignored) and not (
        OWNER_NAME_RE.search(head) or OWNER_NAME_RE.search(head_ignored)
    ):
        return []
    idx = _spdx_header_line_index(ctx.lines)
    spdx_line = f"{prefix} SPDX-License-Identifier: Apache-2.0"
    if ctx.scope == "touched":
        expected_copyright = f"{prefix} Copyright Petri Koistinen"
        copyright_ok = len(ctx.lines) > idx and ctx.lines[idx] == expected_copyright
    else:
        copyright_re = re.compile(
            rf"^{re.escape(prefix)} Copyright (?:{LEGACY_YEAR} )?Petri Koistinen$"
        )
        copyright_ok = len(ctx.lines) > idx and bool(copyright_re.match(ctx.lines[idx]))
    spdx_ok = len(ctx.lines) > idx + 1 and ctx.lines[idx + 1] == spdx_line
    if not copyright_ok or not spdx_ok:
        return [
            f"{_format_loc(ctx)}: expected:\n  {prefix} Copyright Petri Koistinen\n  {spdx_line}"
        ]
    return []


def check_yearless_copyright(ctx: FileContext) -> list[str]:
    if should_skip_common(ctx.path) or ctx.text is None:
        return []
    if ctx.path.rsplit("/", 1)[-1] == "LICENSE":
        return []
    spdx_prefix = comment_prefix(ctx.path)
    header_line_no = _spdx_header_line_index(ctx.lines) + 1 if spdx_prefix else None
    header_failed: bool | None = None
    errors: list[str] = []
    seen_lines: set[int] = set()
    candidate_views = [ctx.lines]
    if "\ufffd" in ctx.text:
        candidate_views.append(
            tuple(ctx.data.decode("utf-8", errors="ignore").splitlines())
        )
    for lines in candidate_views:
        for line_no, line in enumerate(lines, start=1):
            if line_no in seen_lines:
                continue
            match = DATED_COPYRIGHT_RE.search(line)
            if not match:
                continue
            year = match.group("year").strip()
            if ctx.scope == "tree" and year == LEGACY_YEAR:
                continue
            if (
                header_line_no is not None
                and line_no == header_line_no
                and line.startswith(f"{spdx_prefix} Copyright ")
            ):
                if header_failed is None:
                    header_failed = bool(check_spdx_source_header(ctx))
                if header_failed:
                    # Already reported with full two-line guidance by check_spdx_source_header.
                    seen_lines.add(line_no)
                    continue
            seen_lines.add(line_no)
            errors.append(
                f"{_format_loc(ctx, line_no)}: dated copyright notice ({year}); "
                "use yearless 'Copyright Petri Koistinen'"
            )
    return errors


CHECKS: tuple[CheckFn, ...] = (
    check_spdx_source_header,
    check_yearless_copyright,
)


def run_checks(ctx: FileContext, checks: Iterable[CheckFn] = CHECKS) -> list[str]:
    failures: list[str] = []
    for check in checks:
        failures.extend(check(ctx))
    return failures


def parse_raw_diff(raw: bytes) -> Iterator[tuple[str, str, str]]:
    """Yield (path, mode, blob_oid) for added, copied, modified, or typechanged regular files."""
    fields = raw.split(NUL)
    index = 0
    limit = len(fields) - 1  # trailing empty element after final NUL
    while index < limit:
        meta = fields[index].decode("ascii")
        index += 1
        if not meta.startswith(":"):
            raise ValueError(f"unexpected git diff --raw record: {meta!r}")
        parts = meta[1:].split()
        if len(parts) < 5:
            raise ValueError(f"malformed git diff --raw record: {meta!r}")
        _old_mode, new_mode, _old_oid, new_oid, status = parts[:5]
        if status.startswith("R"):
            # Pure 100% rename: consume old and new paths without forcing churn.
            index += 2
            continue
        if status.startswith("C"):
            # Copy introduces a new file; consume old path and inspect new path.
            if index + 1 >= limit:
                break
            index += 1
            path = os.fsdecode(fields[index])
            index += 1
            if new_mode in REGULAR_MODES and not is_zero_oid(new_oid):
                yield path, new_mode, new_oid
            continue
        if index >= limit:
            break
        path = os.fsdecode(fields[index])
        index += 1
        if new_mode in REGULAR_MODES and not is_zero_oid(new_oid):
            yield path, new_mode, new_oid


def diff_entries(repo: pathlib.Path, *diff_args: str) -> list[tuple[str, str, str]]:
    raw = git_bytes(
        repo,
        "-c",
        "diff.renames=true",
        "diff",
        "--raw",
        "--no-abbrev",
        "-M100%",
        "--diff-filter=AMTC",
        "-z",
        *diff_args,
    )
    return list(parse_raw_diff(raw))


def peel_to_commit(repo: pathlib.Path, oid: str) -> str | None:
    res = subprocess.run(
        ["git", "rev-parse", "--verify", f"{oid}^{{commit}}"],
        cwd=repo,
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    if res.returncode != 0:
        return None
    return res.stdout.strip() or None


def is_bot_only_range(repo: pathlib.Path, base: str, head: str) -> bool:
    rev_spec = head if base == empty_tree_oid(repo) else f"{base}..{head}"
    out = git_bytes(repo, "log", "--format=%P%x1f%ae%x1f%ce%x1f%s", rev_spec).decode(
        "utf-8"
    )
    records = [line for line in out.splitlines() if line]
    if not records:
        return False
    for record in records:
        parts = record.split("\x1f", 3)
        if len(parts) != 4:
            return False
        parents, author_email, committer_email, subject = (
            part.strip() for part in parts
        )
        parent_count = len(parents.split())
        if parent_count <= 1:
            if author_email not in BOT_AUTHOR_EMAILS:
                return False
            if committer_email not in BOT_COMMITTER_EMAILS:
                return False
        elif parent_count == 2:
            # Allow strictly controller `PUT /pulls/{n}/update-branch` merges.
            if author_email not in CONTROLLER_BOT_EMAILS:
                return False
            if committer_email not in CONTROLLER_MERGE_COMMITTER_EMAILS:
                return False
            if not CONTROLLER_MERGE_SUBJECT_RE.match(subject):
                return False
        else:
            return False
    return True


def check_commit(repo: pathlib.Path) -> list[str]:
    base = (
        "HEAD"
        if git_ok(repo, "rev-parse", "--verify", "HEAD")
        else empty_tree_oid(repo)
    )
    entries = diff_entries(repo, "--cached", base)
    if not entries:
        return []
    failures: list[str] = []
    with BlobReader(repo) as reader:
        for path, mode, oid in entries:
            ctx = make_context(path, mode, reader.read(oid), scope="touched")
            failures.extend(run_checks(ctx))
    return failures


def resolve_range_base(repo: pathlib.Path, base: str, head: str) -> str:
    if is_zero_oid(base):
        return empty_tree_oid(repo)
    if git_ok(repo, "merge-base", "--is-ancestor", base, head):
        return base
    if git_ok(repo, "merge-base", base, head):
        return git_text(repo, "merge-base", base, head)
    return empty_tree_oid(repo)


def check_range(
    repo: pathlib.Path,
    base: str,
    head: str,
    label: str | None = None,
    allow_bot_scope: bool = False,
) -> list[str]:
    resolved_base = resolve_range_base(repo, base, head)
    entries = diff_entries(repo, resolved_base, head)
    if not entries:
        return []
    scope: Scope = (
        "tree"
        if allow_bot_scope and is_bot_only_range(repo, resolved_base, head)
        else "touched"
    )
    failures: list[str] = []
    with BlobReader(repo) as reader:
        for path, mode, oid in entries:
            ctx = make_context(path, mode, reader.read(oid), scope=scope, label=label)
            failures.extend(run_checks(ctx))
    return failures


def _main_merge_base(repo: pathlib.Path, remote: str, local_oid: str) -> str | None:
    candidates = [
        f"refs/remotes/{remote}/main",
        f"refs/remotes/{remote}/HEAD",
        "refs/remotes/origin/main",
        "refs/remotes/origin/HEAD",
    ]
    seen: set[str] = set()
    for ref in candidates:
        if ref in seen:
            continue
        seen.add(ref)
        if git_ok(repo, "rev-parse", "--verify", ref) and git_ok(
            repo, "merge-base", local_oid, ref
        ):
            return git_text(repo, "merge-base", local_oid, ref)
    return None


def resolve_push_base(
    repo: pathlib.Path,
    remote: str,
    local_oid: str,
    remote_oid: str,
    local_ref: str = "",
) -> str:
    main_mb = _main_merge_base(repo, remote, local_oid)
    if local_ref.startswith("refs/tags/"):
        if main_mb is not None:
            return main_mb
        return empty_tree_oid(repo)
    if local_ref and local_ref != "refs/heads/main" and main_mb is not None:
        return main_mb
    if not is_zero_oid(remote_oid):
        remote_commit = peel_to_commit(repo, remote_oid)
        if remote_commit and git_ok(
            repo, "merge-base", "--is-ancestor", remote_commit, local_oid
        ):
            return remote_commit
    if main_mb is not None:
        return main_mb
    return empty_tree_oid(repo)


def check_push(repo: pathlib.Path, remote: str, stdin_text: str) -> list[str]:
    lines = [line.strip() for line in stdin_text.splitlines() if line.strip()]
    if not lines:
        if not git_ok(repo, "rev-parse", "--verify", "HEAD"):
            return []
        head = git_text(repo, "rev-parse", "HEAD")
        zero = "0" * len(head)
        base = resolve_push_base(repo, remote, head, zero)
        return check_range(repo, base, head)

    failures: list[str] = []
    for line in lines:
        fields = line.split()
        if len(fields) != 4:
            failures.append(f"pre-push: malformed update record: {line!r}")
            continue
        local_ref, local_oid, remote_ref, remote_oid = fields
        if not OID_RE.fullmatch(local_oid) or not OID_RE.fullmatch(remote_oid):
            failures.append(f"pre-push: invalid OID in update record: {line!r}")
            continue
        if is_zero_oid(local_oid):
            continue
        local_commit = peel_to_commit(repo, local_oid)
        if local_commit is None:
            # Tag pointing to a non-commit object (e.g. blob/tree) introduces no commits.
            continue
        effective_ref = remote_ref if remote_ref.startswith("refs/") else local_ref
        base = resolve_push_base(
            repo, remote, local_commit, remote_oid, local_ref=effective_ref
        )
        short_ref = effective_ref.removeprefix("refs/heads/").removeprefix("refs/tags/")
        failures.extend(check_range(repo, base, local_commit, label=short_ref))
    return failures


def check_tree(repo: pathlib.Path, rev: str | None = None) -> list[str]:
    failures: list[str] = []
    if rev is not None:
        raw = git_bytes(repo, "ls-tree", "-r", "-z", rev)
        entries: list[tuple[str, str, str]] = []
        for record in raw.split(NUL):
            if not record:
                continue
            header, _, raw_path = record.partition(b"\t")
            mode, obj_type, oid = header.decode("ascii").split()
            if obj_type == "blob" and mode in REGULAR_MODES:
                entries.append((os.fsdecode(raw_path), mode, oid))
        with BlobReader(repo) as reader:
            for path, mode, oid in entries:
                ctx = make_context(path, mode, reader.read(oid), scope="tree")
                failures.extend(run_checks(ctx))
        return failures

    raw = git_bytes(repo, "ls-files", "-z")
    for raw_path in raw.split(NUL):
        if not raw_path:
            continue
        rel = os.fsdecode(raw_path)
        full = repo / rel
        if not full.is_file() or full.is_symlink():
            continue
        mode = "100755" if os.access(full, os.X_OK) else "100644"
        ctx = make_context(rel, mode, full.read_bytes(), scope="tree")
        failures.extend(run_checks(ctx))
    return failures


def resolve_repo(repo_arg: str | None) -> pathlib.Path:
    cwd = pathlib.Path(repo_arg).resolve() if repo_arg else pathlib.Path.cwd()
    top = subprocess.check_output(
        ["git", "rev-parse", "--show-toplevel"],
        cwd=cwd,
        text=True,
    ).strip()
    return pathlib.Path(top)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--repo",
        default=None,
        help="Path inside target Git repository (defaults to current directory).",
    )
    parser.add_argument(
        "--staged",
        action="store_true",
        help="Alias for the `commit` subcommand (checks staged index blobs).",
    )
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("commit", help="Check staged index blobs (pre-commit).")

    push_p = sub.add_parser(
        "push", help="Check pushed ref updates from stdin (pre-push)."
    )
    push_p.add_argument("remote", nargs="?", default="origin", help="Remote name.")

    range_p = sub.add_parser("range", help="Check files changed between base and head.")
    range_p.add_argument("--base", required=True, help="Base commit OID (or zero OID).")
    range_p.add_argument("--head", default="HEAD", help="Head commit OID or ref.")
    range_p.add_argument(
        "--allow-bot-scope",
        action="store_true",
        help=(
            "Allow Dependabot-only ranges (with verified bot author/committer) "
            "to keep legacy 2026 headers."
        ),
    )

    tree_p = sub.add_parser("tree", help="Audit all tracked files in tree scope.")
    tree_p.add_argument(
        "--rev", default=None, help="Git revision to inspect (default: working tree)."
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    repo = resolve_repo(args.repo)

    if args.staged or args.command == "commit":
        failures = check_commit(repo)
    elif args.command == "push":
        stdin_text = "" if sys.stdin.isatty() else sys.stdin.read()
        failures = check_push(repo, args.remote, stdin_text)
    elif args.command == "range":
        head = git_text(repo, "rev-parse", args.head)
        base = (
            args.base
            if is_zero_oid(args.base)
            else git_text(repo, "rev-parse", args.base)
        )
        failures = check_range(repo, base, head, allow_bot_scope=args.allow_bot_scope)
    elif args.command == "tree" or args.command is None:
        failures = check_tree(repo, getattr(args, "rev", None))
    else:
        raise AssertionError(f"unhandled command: {args.command}")

    if failures:
        print("Touched-files gate failed:", file=sys.stderr)
        for err in failures:
            print(err, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

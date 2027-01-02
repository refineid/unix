#!/usr/bin/env python3
# Copyright Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for touched-files-gate.py."""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("touched-files-gate.py").resolve()
LEGACY_YEAR = "2026"
NEXT_YEAR = "2027"
BOT_EMAIL = "49699333+dependabot[bot]@users.noreply.github.com"
CONTROLLER_BOT_EMAIL = (
    "368564779+refineid-dependabot-automerge[bot]@users.noreply.github.com"
)


def dated_line(prefix: str, year: str = LEGACY_YEAR) -> str:
    return f"{prefix} Copyright {year} Petri Koistinen\n"


def yearless_spdx(prefix: str) -> str:
    return f"{prefix} Copyright Petri Koistinen\n{prefix} SPDX-License-Identifier: Apache-2.0\n"


def legacy_spdx(prefix: str, year: str = LEGACY_YEAR) -> str:
    return (
        f"{prefix} Copyright {year} Petri Koistinen\n"
        f"{prefix} SPDX-License-Identifier: Apache-2.0\n"
    )


class TouchedFilesGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.env = os.environ.copy()
        for key in subprocess.check_output(
            ["git", "rev-parse", "--local-env-vars"], text=True
        ).split():
            self.env.pop(key, None)
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.name", "Petri Koistinen")
        self.git("config", "user.email", "petri.koistinen@refineid.fi")
        self.write("legacy.rs", legacy_spdx("//") + "fn main() {}\n")
        self.write(
            "docs/guide.md",
            f"<!-- Copyright {LEGACY_YEAR} Petri Koistinen -->\n# Guide\n",
        )
        self.write(
            "config.yml", f"# Copyright {LEGACY_YEAR} Petri Koistinen\nkey: value\n"
        )
        self.write(
            "LICENSE", "Apache License\nCopyright [yyyy] [name of copyright owner]\n"
        )
        self.write(
            "third_party.rs",
            "// Copyright 2024 Example Corp\n// SPDX-License-Identifier: MIT\nfn other() {}\n",
        )
        self.commit("Initial legacy tree")
        self.base = self.git("rev-parse", "HEAD").strip()
        self.git("update-ref", "refs/remotes/origin/main", self.base)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def git(self, *args: str, env: dict[str, str] | None = None) -> str:
        return subprocess.check_output(
            ["git", *args],
            cwd=self.root,
            text=True,
            stderr=subprocess.PIPE,
            env=env or self.env,
        )

    def write(self, rel: str, content: str) -> None:
        target = self.root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")

    def commit(
        self,
        msg: str = "Change",
        author_email: str | None = None,
        committer_email: str | None = None,
    ) -> str:
        self.git("add", "-A")
        env = dict(self.env)
        if author_email:
            env["GIT_AUTHOR_EMAIL"] = author_email
            env["GIT_AUTHOR_NAME"] = "dependabot[bot]"
        if committer_email:
            env["GIT_COMMITTER_EMAIL"] = committer_email
            env["GIT_COMMITTER_NAME"] = "dependabot[bot]"
        self.git("-c", "core.hooksPath=/dev/null", "commit", "-qm", msg, env=env)
        return self.git("rev-parse", "HEAD").strip()

    def run_gate(
        self,
        *args: str,
        stdin: str = "",
        cwd: Path | None = None,
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["python3", "-B", str(SCRIPT), *args],
            cwd=cwd or self.root,
            check=False,
            input=stdin,
            text=True,
            capture_output=True,
            env=self.env,
        )

    def test_tree_mode_allows_legacy_2026_and_yearless(self) -> None:
        self.assertEqual(self.run_gate("tree").returncode, 0)
        self.assertEqual(self.run_gate("tree", "--rev", "HEAD").returncode, 0)
        self.write("fresh.rs", yearless_spdx("//") + "fn fresh() {}\n")
        self.commit("Add yearless file")
        self.assertEqual(self.run_gate("tree", "--rev", "HEAD").returncode, 0)

    def test_tree_mode_rejects_new_year_and_missing_spdx(self) -> None:
        self.write("future.rs", legacy_spdx("//", NEXT_YEAR) + "fn future() {}\n")
        self.commit("Introduce future year")
        res = self.run_gate("tree", "--rev", "HEAD")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("future.rs", res.stderr)

        self.write("future.rs", "fn no_header() {}\n")
        self.commit("Drop header")
        res = self.run_gate("tree", "--rev", "HEAD")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("expected:", res.stderr)

    def test_commit_rejects_dated_header_on_touched_source_and_non_code(self) -> None:
        self.write("legacy.rs", legacy_spdx("//") + "fn main() { let _ = 1; }\n")
        self.git("add", "legacy.rs")
        res = self.run_gate("commit")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("legacy.rs", res.stderr)

        self.write("legacy.rs", yearless_spdx("//") + "fn main() { let _ = 1; }\n")
        self.git("add", "legacy.rs")
        self.assertEqual(self.run_gate("commit").returncode, 0)

        # Markdown, YAML, and mid-file strings must also drop the year when touched.
        self.write(
            "docs/guide.md",
            f"<!-- Copyright {LEGACY_YEAR} Petri Koistinen -->\n# Updated Guide\n",
        )
        self.git("add", "docs/guide.md")
        res = self.run_gate("commit")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("docs/guide.md:1", res.stderr)

        self.write(
            "docs/guide.md", "<!-- Copyright Petri Koistinen -->\n# Updated Guide\n"
        )
        self.git("add", "docs/guide.md")
        self.assertEqual(self.run_gate("commit").returncode, 0)

        self.write(
            "app/Info.pbxproj",
            f"INFOPLIST_KEY_NSHumanReadableCopyright = "
            f'"Copyright {LEGACY_YEAR} Petri Koistinen";\n',
        )
        self.git("add", "app/Info.pbxproj")
        res = self.run_gate("commit")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("app/Info.pbxproj:1", res.stderr)

        self.write(
            "app/Info.pbxproj",
            'INFOPLIST_KEY_NSHumanReadableCopyright = "Copyright Petri Koistinen";\n',
        )
        self.git("add", "app/Info.pbxproj")
        self.assertEqual(self.run_gate("commit").returncode, 0)

    def test_commit_inspects_staged_blob_not_worktree(self) -> None:
        self.write(
            "new file.py", "#!/usr/bin/env python3\n" + legacy_spdx("#") + "print(1)\n"
        )
        self.git("add", "new file.py")
        # Fix working tree without re-staging: gate must still fail on the staged blob.
        self.write(
            "new file.py",
            "#!/usr/bin/env python3\n" + yearless_spdx("#") + "print(1)\n",
        )
        res = self.run_gate("--staged")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("new file.py", res.stderr)

        # Stage the fixed version, then break working tree: gate must pass on the staged blob.
        self.git("add", "new file.py")
        self.write("new file.py", "broken without header\n")
        self.assertEqual(self.run_gate("--staged").returncode, 0)

    def test_pure_rename_does_not_force_churn_but_modified_rename_does(self) -> None:
        self.git("mv", "legacy.rs", "moved_legacy.rs")
        self.assertEqual(self.run_gate("commit").returncode, 0)

        self.write("moved_legacy.rs", legacy_spdx("//") + "fn main() { let _ = 2; }\n")
        self.git("add", "moved_legacy.rs")
        res = self.run_gate("commit")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("moved_legacy.rs", res.stderr)

    def test_third_party_and_markdown_in_githooks_and_binary(self) -> None:
        self.write(
            "third_party.rs",
            "// Copyright 2024 Example Corp\n// SPDX-License-Identifier: MIT\nfn updated() {}\n",
        )
        self.write("githooks/README.md", "# Hooks\n")
        binary = self.root / "icon.bin"
        binary.write_bytes(b"\x00\x01Copyright 2026 Petri Koistinen\x00")
        self.git("add", "third_party.rs", "githooks/README.md", "icon.bin")
        self.assertEqual(self.run_gate("commit").returncode, 0)

    def test_push_catches_bypassed_commit_and_handles_sha256(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            subprocess.check_call(
                ["git", "init", "-q", "-b", "main", "--object-format=sha256"],
                cwd=repo,
                env=self.env,
            )
            subprocess.check_call(
                ["git", "config", "user.name", "Petri Koistinen"],
                cwd=repo,
                env=self.env,
            )
            subprocess.check_call(
                ["git", "config", "user.email", "petri.koistinen@refineid.fi"],
                cwd=repo,
                env=self.env,
            )
            (repo / "a.rs").write_text(
                legacy_spdx("//") + "fn a() {}\n", encoding="utf-8"
            )
            subprocess.check_call(["git", "add", "."], cwd=repo, env=self.env)
            subprocess.check_call(
                ["git", "-c", "core.hooksPath=/dev/null", "commit", "-qm", "Init"],
                cwd=repo,
                env=self.env,
            )
            base = subprocess.check_output(
                ["git", "rev-parse", "HEAD"], cwd=repo, text=True, env=self.env
            ).strip()
            self.assertEqual(len(base), 64)
            subprocess.check_call(
                ["git", "update-ref", "refs/remotes/origin/main", base],
                cwd=repo,
                env=self.env,
            )

            # Bypass pre-commit and modify legacy file without removing the year.
            (repo / "a.rs").write_text(
                legacy_spdx("//") + "fn a() { let _ = 1; }\n", encoding="utf-8"
            )
            subprocess.check_call(["git", "add", "."], cwd=repo, env=self.env)
            subprocess.check_call(
                ["git", "-c", "core.hooksPath=/dev/null", "commit", "-qm", "Bypassed"],
                cwd=repo,
                env=self.env,
            )
            head = subprocess.check_output(
                ["git", "rev-parse", "HEAD"], cwd=repo, text=True, env=self.env
            ).strip()

            for old in ("0" * 64, base):
                res = self.run_gate(
                    "push",
                    "origin",
                    stdin=f"refs/heads/main {head} refs/heads/main {old}\n",
                    cwd=repo,
                )
                self.assertNotEqual(res.returncode, 0)
                self.assertIn("a.rs", res.stderr)

            # Deleting a branch introduces no files and passes.
            res = self.run_gate(
                "push",
                "origin",
                stdin=f"(delete) {'0' * 64} refs/heads/topic {head}\n",
                cwd=repo,
            )
            self.assertEqual(res.returncode, 0)

            # Fix the header in a new commit; net diff now passes push and range.
            (repo / "a.rs").write_text(
                yearless_spdx("//") + "fn a() { let _ = 1; }\n", encoding="utf-8"
            )
            subprocess.check_call(["git", "add", "."], cwd=repo, env=self.env)
            subprocess.check_call(
                [
                    "git",
                    "-c",
                    "core.hooksPath=/dev/null",
                    "commit",
                    "-qm",
                    "Remove year",
                ],
                cwd=repo,
                env=self.env,
            )
            fixed_head = subprocess.check_output(
                ["git", "rev-parse", "HEAD"], cwd=repo, text=True, env=self.env
            ).strip()
            res = self.run_gate(
                "push",
                "origin",
                stdin=f"refs/heads/main {fixed_head} refs/heads/main {base}\n",
                cwd=repo,
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            res = self.run_gate("range", "--base", base, "--head", fixed_head, cwd=repo)
            self.assertEqual(res.returncode, 0, msg=res.stderr)

    def test_dependabot_only_range_requires_flag_committer_and_no_merges(self) -> None:
        self.write(
            "config.yml", f"# Copyright {LEGACY_YEAR} Petri Koistinen\nkey: bumped\n"
        )
        spoofed_head = self.commit("Spoofed author", author_email=BOT_EMAIL)
        # Without --allow-bot-scope, or with non-bot committer, must fail.
        self.assertNotEqual(
            self.run_gate(
                "range", "--base", self.base, "--head", spoofed_head
            ).returncode,
            0,
        )
        self.assertNotEqual(
            self.run_gate(
                "range",
                "--base",
                self.base,
                "--head",
                spoofed_head,
                "--allow-bot-scope",
            ).returncode,
            0,
        )

        # Genuine bot author + committer + --allow-bot-scope allows legacy 2026 header.
        self.git("reset", "--hard", self.base)
        self.write(
            "config.yml", f"# Copyright {LEGACY_YEAR} Petri Koistinen\nkey: bumped\n"
        )
        bot_head = self.commit(
            "Bump action pin", author_email=BOT_EMAIL, committer_email=BOT_EMAIL
        )
        res = self.run_gate(
            "range", "--base", self.base, "--head", bot_head, "--allow-bot-scope"
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr)

        # Without --allow-bot-scope (local commit/push), still rejected.
        self.assertNotEqual(
            self.run_gate("range", "--base", self.base, "--head", bot_head).returncode,
            0,
        )

        # Bot author + GitHub web-merge committer is also allowed with --allow-bot-scope.
        self.git("reset", "--hard", self.base)
        self.write(
            "config.yml",
            f"# Copyright {LEGACY_YEAR} Petri Koistinen\nkey: bumped-web\n",
        )
        web_bot_head = self.commit(
            "Bump action pin (web)",
            author_email=BOT_EMAIL,
            committer_email="noreply@github.com",
        )
        res = self.run_gate(
            "range", "--base", self.base, "--head", web_bot_head, "--allow-bot-scope"
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr)

        # Human merge commit disqualifies bot-only scope.
        self.git("checkout", "-qb", "side", self.base)
        self.write("side.rs", legacy_spdx("//") + "fn side() {}\n")
        side_head = self.commit(
            "Side commit", author_email=BOT_EMAIL, committer_email=BOT_EMAIL
        )
        self.git("checkout", "-q", "main")
        self.git(
            "-c",
            "core.hooksPath=/dev/null",
            "merge",
            "--no-ff",
            "-qm",
            "Merge side",
            side_head,
        )
        merge_head = self.git("rev-parse", "HEAD").strip()
        self.assertNotEqual(
            self.run_gate(
                "range", "--base", self.base, "--head", merge_head, "--allow-bot-scope"
            ).returncode,
            0,
        )

        # Controller `PUT /pulls/{n}/update-branch` merge preserves bot-only scope.
        self.git("reset", "--hard", self.base)
        self.git("checkout", "-qb", "dep-branch", self.base)
        self.write(
            "config.yml", f"# Copyright {LEGACY_YEAR} Petri Koistinen\nkey: dep\n"
        )
        dep_head = self.commit(
            "Bump dep", author_email=BOT_EMAIL, committer_email=BOT_EMAIL
        )
        self.git("checkout", "-q", "main")
        self.write("main_only.rs", yearless_spdx("//") + "fn main_only() {}\n")
        new_main = self.commit("Main advance")
        self.git("checkout", "-q", "dep-branch")
        merge_env = dict(self.env)
        merge_env["GIT_AUTHOR_NAME"] = "refineid-dependabot-automerge[bot]"
        merge_env["GIT_AUTHOR_EMAIL"] = CONTROLLER_BOT_EMAIL
        merge_env["GIT_COMMITTER_NAME"] = "GitHub"
        merge_env["GIT_COMMITTER_EMAIL"] = "noreply@github.com"
        self.git(
            "-c",
            "core.hooksPath=/dev/null",
            "merge",
            "--no-ff",
            "-qm",
            "Merge branch 'main' into dependabot/cargo/dep-1.0.0",
            new_main,
            env=merge_env,
        )
        updated_dep_head = self.git("rev-parse", "HEAD").strip()
        self.assertNotEqual(updated_dep_head, dep_head)
        res = self.run_gate(
            "range", "--base", new_main, "--head", updated_dep_head, "--allow-bot-scope"
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.git("checkout", "-q", "main")

        # New year is forbidden even for bots.
        self.git("reset", "--hard", self.base)
        self.write(
            "config.yml", f"# Copyright {NEXT_YEAR} Petri Koistinen\nkey: bumped2\n"
        )
        bad_bot_head = self.commit(
            "Bad year from bot", author_email=BOT_EMAIL, committer_email=BOT_EMAIL
        )
        res = self.run_gate(
            "range", "--base", self.base, "--head", bad_bot_head, "--allow-bot-scope"
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("config.yml:1", res.stderr)

    def test_zero_base_range_checks_all_commits_not_just_tip(self) -> None:
        self.write("first.rs", legacy_spdx("//") + "fn first() {}\n")
        self.commit("First commit with legacy year")
        self.write("second.rs", yearless_spdx("//") + "fn second() {}\n")
        head = self.commit("Second clean commit")
        res = self.run_gate("range", "--base", "0" * 40, "--head", head)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("first.rs", res.stderr)

    def test_copy_detection_still_checks_copied_file(self) -> None:
        copied = self.root / "copied_legacy.rs"
        copied.write_text(
            (self.root / "legacy.rs").read_text(encoding="utf-8"), encoding="utf-8"
        )
        self.git("config", "diff.renames", "copies")
        self.git("add", "copied_legacy.rs")
        res = self.run_gate("commit")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("copied_legacy.rs", res.stderr)

    def test_annotated_tag_and_url_remote_push(self) -> None:
        self.write("clean.rs", yearless_spdx("//") + "fn clean() {}\n")
        clean_head = self.commit("Clean change")
        self.git("tag", "-a", "v1.0", "-m", "Release v1.0", clean_head)
        tag_oid = self.git("rev-parse", "refs/tags/v1.0").strip()
        # Push annotated tag to a URL remote (falls back to origin/main).
        res = self.run_gate(
            "push",
            "https://example.invalid/repo.git",
            stdin=f"refs/tags/v1.0 {tag_oid} refs/tags/v1.0 {'0' * 40}\n",
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr)

    def test_nul_and_invalid_utf8_and_variant_header_rejected(self) -> None:
        # NUL byte in a source file must fail, not bypass as binary.
        nul_file = self.root / "sneaky.rs"
        nul_file.write_bytes(yearless_spdx("//").encode("utf-8") + b"fn a() {}\x00\n")
        self.git("add", "sneaky.rs")
        res = self.run_gate("commit")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("NUL byte", res.stderr)
        self.git("reset", "HEAD", "sneaky.rs")
        nul_file.unlink()

        # Invalid UTF-8 byte inside header line must fail, not be dropped by ignore.
        bad_utf8 = self.root / "utf8.rs"
        bad_utf8.write_bytes(
            b"// Copyright \xffPetri Koistinen\n// SPDX-License-Identifier: Apache-2.0\n"
        )
        self.git("add", "utf8.rs")
        res = self.run_gate("commit")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("utf8.rs", res.stderr)
        self.git("reset", "HEAD", "utf8.rs")
        bad_utf8.unlink()

        # Invalid UTF-8 byte inside owner name must not hide owner or dated notice.
        owner_utf8 = self.root / "owner_utf8.rs"
        owner_utf8.write_bytes(
            b"// Copyright 2026 Petri \xffKoistinen\n// SPDX-License-Identifier: Apache-2.0\n"
        )
        self.git("add", "owner_utf8.rs")
        res = self.run_gate("commit")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("owner_utf8.rs", res.stderr)
        self.git("reset", "HEAD", "owner_utf8.rs")
        owner_utf8.unlink()

        md_utf8 = self.root / "note.md"
        md_utf8.write_bytes(b"<!-- Copyright 2026 \xffPetri Koistinen -->\n# Note\n")
        self.git("add", "note.md")
        res = self.run_gate("commit")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("note.md:1", res.stderr)
        self.git("reset", "HEAD", "note.md")
        md_utf8.unlink()

        # Variant spacing/case in dated header must not slip through as third-party.
        self.write(
            "variant.rs",
            f"// Copyright {LEGACY_YEAR}  Petri Koistinen\n"
            "// SPDX-License-Identifier: Apache-2.0\nfn v() {}\n",
        )
        self.git("add", "variant.rs")
        res = self.run_gate("commit")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("variant.rs", res.stderr)
        self.git("reset", "HEAD", "variant.rs")
        (self.root / "variant.rs").unlink()

        self.write(
            "lower.rs",
            f"// copyright {LEGACY_YEAR} petri koistinen\n"
            "// SPDX-License-Identifier: Apache-2.0\nfn l() {}\n",
        )
        self.git("add", "lower.rs")
        res = self.run_gate("commit")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("lower.rs", res.stderr)

    def test_merge_main_and_published_tag_push_do_not_flag_legacy_files(self) -> None:
        # Topic branch starts at self.base and pushes a clean file.
        self.git("checkout", "-qb", "topic", self.base)
        self.write("topic.rs", yearless_spdx("//") + "fn t() {}\n")
        topic_v1 = self.commit("Topic clean change")

        # Main advances with a legacy-dated file (e.g. historical or Dependabot).
        self.git("checkout", "-q", "main")
        self.write("main_legacy.rs", legacy_spdx("//") + "fn m() {}\n")
        main_v2 = self.commit("Main legacy commit")
        self.git("update-ref", "refs/remotes/origin/main", main_v2)

        # Merge main into topic and push update to existing remote topic branch.
        self.git("checkout", "-q", "topic")
        self.git(
            "-c",
            "core.hooksPath=/dev/null",
            "merge",
            "--no-ff",
            "-qm",
            "Merge main",
            main_v2,
        )
        topic_v2 = self.git("rev-parse", "HEAD").strip()
        res = self.run_gate(
            "push",
            "origin",
            stdin=f"refs/heads/topic {topic_v2} refs/heads/topic {topic_v1}\n",
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr)

        # Moving a tag from base to main_v2 must not recheck already-published main history.
        res = self.run_gate(
            "push",
            "origin",
            stdin=f"refs/tags/v2.0 {main_v2} refs/tags/v2.0 {self.base}\n",
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr)

    def test_unborn_initial_commit_works(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            subprocess.check_call(
                ["git", "init", "-q", "-b", "main"], cwd=repo, env=self.env
            )
            (repo / "init.sh").write_text(
                "#!/bin/sh\n" + legacy_spdx("#") + "exit 0\n", encoding="utf-8"
            )
            subprocess.check_call(["git", "add", "init.sh"], cwd=repo, env=self.env)
            res = self.run_gate("commit", cwd=repo)
            self.assertNotEqual(res.returncode, 0)
            (repo / "init.sh").write_text(
                "#!/bin/sh\n" + yearless_spdx("#") + "exit 0\n", encoding="utf-8"
            )
            subprocess.check_call(["git", "add", "init.sh"], cwd=repo, env=self.env)
            self.assertEqual(self.run_gate("commit", cwd=repo).returncode, 0)

    def test_range_with_diverged_base_uses_merge_base(self) -> None:
        # Advance main with a legacy-dated file (untouched by PR branch).
        self.git("checkout", "-qb", "pr-branch", self.base)
        self.write("pr_only.rs", yearless_spdx("//") + "fn pr() {}\n")
        pr_head = self.commit("PR change")

        self.git("checkout", "-q", "main")
        self.write("other_main.rs", legacy_spdx("//") + "fn main_other() {}\n")
        main_head = self.commit("Main moved forward")

        res = self.run_gate("range", "--base", main_head, "--head", pr_head)
        self.assertEqual(res.returncode, 0, msg=res.stderr)


if __name__ == "__main__":
    unittest.main()

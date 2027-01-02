#!/usr/bin/env python3
# Copyright Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
"""Validate GitHub Actions workflow security and policy invariants.

Usage:
  python3 tools/test-workflow-policy.py
"""

from __future__ import annotations

import re
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS_DIR = ROOT / ".github" / "workflows"
HEX_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
USES_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)")
BUILD_PATTERNS = (
    "cargo build",
    "cargo check",
    "cargo test",
    "cargo clippy",
    "nix build",
    "nix flake",
    "nix develop",
    "script/package-deb.sh",
    "script/package-freebsd.sh",
    "tools/update-core.sh",
)


def split_jobs(source: str) -> dict[str, str]:
    """Split top-level `jobs:` block into `{job_name: job_text}`."""
    lines = source.splitlines()
    jobs_idx = next((i for i, line in enumerate(lines) if line == "jobs:"), None)
    if jobs_idx is None:
        return {}
    jobs: dict[str, list[str]] = {}
    current: str | None = None
    for line in lines[jobs_idx + 1 :]:
        if line and not line.startswith(" ") and not line.startswith("#"):
            break
        if re.match(r"^  [A-Za-z0-9_-]+:\s*$", line):
            current = line.strip().rstrip(":")
            jobs[current] = [line]
        elif current is not None:
            jobs[current].append(line)
    return {name: "\n".join(body) for name, body in jobs.items()}


class WorkflowPolicyTests(unittest.TestCase):
    def test_vet_refresh_preserves_exemptions(self) -> None:
        refresh = split_jobs(self.workflows["refresh-vet-imports.yml"])["refresh"]
        script = refresh.split("id: regen", 1)[1].split("run: |", 1)[1]
        commands = textwrap.dedent(script.split("PYTHONDONTWRITEBYTECODE", 1)[0])
        # Simulate cargo-vet pruning config during regeneration.
        stub = """
        git() { echo base; }
        GITHUB_OUTPUT=/dev/null
        cargo() {
            if [[ "$*" == "vet regenerate imports --store-path "* ]]; then
                test "$(cat "$5/config.toml")" = original
                echo pruned > "$5/config.toml"
                echo refreshed > "$5/imports.lock"
            else
                test "$*" = "vet --locked --no-minimize-exemptions"
                test "$(cat supply-chain/config.toml)" = original
                test "$(cat supply-chain/imports.lock)" = refreshed
                echo verified
            fi
        }
        """
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp) / "supply-chain"
            store.mkdir()
            (store / "config.toml").write_text("original")
            (store / "imports.lock").write_text("old")
            result = subprocess.run(
                ["bash", "-c", stub + commands],
                cwd=tmp, check=True, capture_output=True, text=True,
            )
            self.assertEqual(result.stdout.strip(), "verified")
            self.assertEqual((store / "config.toml").read_text(), "original")

    @classmethod
    def setUpClass(cls) -> None:
        cls.workflows = {
            path.name: path.read_text(encoding="utf-8")
            for path in sorted(WORKFLOWS_DIR.glob("*.yml"))
        }

    def test_workflows_exist(self) -> None:
        self.assertGreater(len(self.workflows), 0)

    def test_all_external_actions_are_sha_pinned(self) -> None:
        for name, text in self.workflows.items():
            for line_no, line in enumerate(text.splitlines(), start=1):
                match = USES_RE.match(line)
                if not match:
                    continue
                target = match.group(1)
                if target.startswith("./"):
                    continue
                with self.subTest(workflow=name, line=line_no, uses=target):
                    self.assertIn("@", target)
                    ref = target.rsplit("@", 1)[1]
                    self.assertRegex(
                        ref,
                        HEX_SHA_RE,
                        f"{name}:{line_no} action is not pinned to a 40-char commit SHA: {target}",
                    )

    def test_no_curl_pipe_shell_or_blind_force_push(self) -> None:
        for name, text in self.workflows.items():
            with self.subTest(workflow=name):
                self.assertNotRegex(
                    text,
                    r"curl\b[^\n]*\|\s*sh\b",
                    f"{name} must not pipe curl directly into sh",
                )
                self.assertNotRegex(
                    text,
                    r"git\s+push\s+--force(\s|$)",
                    f"{name} must not run blind git push --force",
                )

    def test_build_jobs_never_hold_write_permissions_and_drop_credentials(self) -> None:
        for name, text in self.workflows.items():
            for job_name, job_text in split_jobs(text).items():
                non_comment = "\n".join(
                    line for line in job_text.splitlines() if not line.lstrip().startswith("#")
                )
                if not any(pat in non_comment for pat in BUILD_PATTERNS):
                    continue
                with self.subTest(workflow=name, job=job_name):
                    self.assertNotRegex(
                        non_comment,
                        r"\b(contents|pull-requests):\s*write\b",
                        f"{name}:{job_name} runs build code and must not hold write permissions",
                    )
                    if "actions/checkout@" in non_comment:
                        self.assertIn(
                            "persist-credentials: false",
                            non_comment,
                            f"{name}:{job_name} must disable persist-credentials on checkout",
                        )
                        self.assertIn(
                            "submodules: true",
                            non_comment,
                            f"{name}:{job_name} must check out the core submodule",
                        )

    def test_package_cache_stays_in_build_jobs(self) -> None:
        jobs = split_jobs(self.workflows["packages.yml"])
        for name, body in jobs.items():
            with self.subTest(job=name):
                if name not in ("deb", "freebsd"):
                    self.assertNotIn("path: cargo-cache", body)
                    self.assertNotIn("package-with-cache.sh", body)
                    continue
                self.assertEqual(body.count("${{ github.sha }}"), 2)
                self.assertIn("github.event_name == 'workflow_dispatch' && hashFiles('cargo-cache-ready')", body)
                self.assertEqual(body.count("path: cargo-cache\n"), 2)
                build = body.index("sh tools/package-with-cache.sh")
                restore = body[body.index("Restore Cargo dependencies"):build]
                self.assertIn("digest-mismatch: error", restore)
                self.assertIn("if: steps.restore.outcome == 'failure'", restore)
                self.assertIn("run: rm -rf cargo-cache", restore)
                self.assertLess(body.index("actions/download-artifact@"), build)
                self.assertGreater(body.index("Save Cargo dependencies"), build)
        self.assertIn("cargo-ubuntu-${{ matrix.arch }}-", jobs["deb"])
        self.assertIn("cargo-freebsd-amd64-", jobs["freebsd"])
        self.assertIn("!inputs.build_only", jobs["repository"])
        for name in ("release", "repository"):
            self.assertIn("pattern: '{deb-*,pkg-*}'", jobs[name])
        self.assertIn("workflows/packages.yml/runs?event=workflow_dispatch&status=success", jobs["prepare"])
        self.assertIn('if [ "$GITHUB_REF_TYPE" = tag ]; then branch=main; fi', jobs["prepare"])

    def test_track_core_and_flake_update_isolate_writes_from_builds(self) -> None:
        for name in ("track-core-main.yml", "flake-update.yml"):
            text = self.workflows[name]
            with self.subTest(workflow=name):
                self.assertIn("permissions: {}", text)
                jobs = split_jobs(text)
                self.assertIn("check", jobs)
                self.assertGreaterEqual(len(jobs), 2)

    def test_repository_hygiene_remains_in_local_source_gate(self) -> None:
        source_checks = (ROOT / "tools" / "run-source-checks.sh").read_text(
            encoding="utf-8"
        )
        self.assertIn("tools/verify-hygiene.sh", source_checks)
        self.assertIn("tools/test-workflow-policy.py", source_checks)


if __name__ == "__main__":
    unittest.main()

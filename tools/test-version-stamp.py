#!/usr/bin/env python3
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
"""Regression tests for tools/version-stamp.sh."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import unittest

SCRIPT_SRC = Path(__file__).resolve().parent / "version-stamp.sh"


class VersionStampTests(unittest.TestCase):
    def _make_sandbox(self, tmp: str, fake_date: str = "26 12 18") -> tuple[Path, dict[str, str]]:
        root = Path(tmp)
        tools = root / "tools"
        tools.mkdir()
        script = tools / "version-stamp.sh"
        shutil.copy2(SCRIPT_SRC, script)
        script.chmod(script.stat().st_mode | stat.S_IXUSR)

        fake_bin = root / "fake-bin"
        fake_bin.mkdir()
        date_bin = fake_bin / "date"
        date_bin.write_text(f"#!/bin/sh\necho '{fake_date}'\n", encoding="utf-8")
        date_bin.chmod(0o755)

        env = dict(os.environ)
        env["PATH"] = f"{fake_bin}:{env.get('PATH', '')}"
        return root, env

    def test_stamps_only_workspace_members_and_preserves_core_submodule_versions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root, env = self._make_sandbox(tmp, "26 12 18")
            (root / "crates" / "client").mkdir(parents=True)
            (root / "crates" / "client" / "Cargo.toml").write_text(
                '[package]\nname = "refineid-client"\nversion.workspace = true\n',
                encoding="utf-8",
            )
            (root / "tools" / "xtask").mkdir(parents=True)
            (root / "tools" / "xtask" / "Cargo.toml").write_text(
                '[package]\nname = "xtask"\nversion.workspace = true\n',
                encoding="utf-8",
            )
            (root / "Cargo.toml").write_text(
                '[workspace]\nmembers = [\n    "crates/client",\n    "tools/xtask",\n]\n'
                'exclude = ["core"]\n\n[workspace.package]\nversion = "26.12.17"\n',
                encoding="utf-8",
            )
            (root / "Cargo.lock").write_text(
                '[[package]]\nname = "refineid-client"\nversion = "26.12.17"\n\n'
                '[[package]]\nname = "xtask"\nversion = "26.12.17"\n\n'
                '[[package]]\nname = "refineid-apdu"\nversion = "26.12.17"\n\n'
                '[[package]]\nname = "third-party"\nversion = "26.12.17"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n',
                encoding="utf-8",
            )

            proc = subprocess.run(
                [str(root / "tools" / "version-stamp.sh")],
                cwd=root,
                env=env,
                text=True,
                capture_output=True,
                check=True,
            )
            self.assertEqual(proc.stdout.strip(), "version-stamp: 26.12.17 -> 26.12.18")
            self.assertIn('version = "26.12.18"', (root / "Cargo.toml").read_text(encoding="utf-8"))

            lock = (root / "Cargo.lock").read_text(encoding="utf-8")
            self.assertIn('name = "refineid-client"\nversion = "26.12.18"', lock)
            self.assertIn('name = "xtask"\nversion = "26.12.18"', lock)
            # Core submodule crate (no source line, same old version) must remain untouched.
            self.assertIn('name = "refineid-apdu"\nversion = "26.12.17"', lock)
            # External crate must remain untouched.
            self.assertIn('name = "third-party"\nversion = "26.12.17"', lock)

            # Second run on the same UTC day is a silent no-op.
            second = subprocess.run(
                [str(root / "tools" / "version-stamp.sh")],
                cwd=root,
                env=env,
                text=True,
                capture_output=True,
                check=True,
            )
            self.assertEqual(second.stdout, "")


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
"""Usage: python3 -B tools/test-push-scope.py."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import unittest

SCRIPT = Path(__file__).with_name("push-scope.py").resolve()
SPEC = importlib.util.spec_from_file_location("unix_push_scope", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
push_scope = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(push_scope)


class UnixPushScopeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.dir_to_pkg = {
            "crates/client": "refineid-client",
            "crates/gui-fltk": "refineid-gui-fltk",
            "crates/gui": "refineid-gui",
            "crates/pkcs11": "refineid-unix-pkcs11",
            "crates/pkcs11-local": "refineid-unix-pkcs11-local",
        }
        self.rev_deps = {
            "refineid-client": {"refineid-gui", "refineid-unix-pkcs11"},
            "refineid-gui-fltk": {"refineid-gui"},
            "refineid-gui": set(),
            "refineid-unix-pkcs11": set(),
            "refineid-unix-pkcs11-local": set(),
        }
        self.all_pkgs = set(self.dir_to_pkg.values())

    def classify(self, paths: list[str]) -> dict[str, object]:
        return push_scope.classify_paths(paths, self.dir_to_pkg, self.rev_deps, self.all_pkgs)

    def test_meta_only_skips_rust(self) -> None:
        scope = self.classify([".github/workflows/ci.yml", "git/hook/pre-push", "tools/verify-push.sh"])
        self.assertEqual(scope["SCOPE_MODE"], "meta")
        self.assertFalse(scope["RUN_RUST"])
        self.assertFalse(scope["RUN_AUDIT"])

    def test_leaf_gui_scopes_without_pkcs11_lanes(self) -> None:
        scope = self.classify(["crates/gui-fltk/src/lib.rs"])
        self.assertEqual(scope["SCOPE_MODE"], "scoped")
        self.assertEqual(scope["AFFECTED_PACKAGES"], ["refineid-gui", "refineid-gui-fltk"])
        self.assertFalse(scope["RUN_PKCS11_PIN_CHANGE"])
        self.assertFalse(scope["RUN_PKCS11_LOCAL_PIN_CHANGE"])

    def test_submodule_or_lockfile_falls_back_to_full(self) -> None:
        for path in ("core", "Cargo.lock", "crates/client/Cargo.toml", "flake.lock"):
            with self.subTest(path=path):
                scope = self.classify([path])
                self.assertEqual(scope["SCOPE_MODE"], "full")
                self.assertTrue(scope["RUN_AUDIT"])
                self.assertTrue(scope["RUN_VET"])


if __name__ == "__main__":
    unittest.main()

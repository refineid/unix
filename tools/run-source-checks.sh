#!/bin/sh
# Copyright Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
# Keep this script 100% POSIX sh compatible.
#
# Run the source-only checks shared by the commit and push gates.
# Pass --meta-only when only non-Rust scripts, hooks, workflows, or docs changed.
set -eu

meta_only=0
if [ "${1:-}" = "--meta-only" ]; then
    meta_only=1
fi

root=$(git rev-parse --show-toplevel)
cd "$root"

if [ "$meta_only" -eq 0 ]; then
    cargo fmt --check
    cargo run -q -p xtask -- check-magic-numbers "$@"
fi

"$root/tools/verify-hygiene.sh"
PYTHONDONTWRITEBYTECODE=1 python3 "$root/tools/test-documentation-gate.py"
PYTHONDONTWRITEBYTECODE=1 python3 "$root/tools/test-touched-files-gate.py"
PYTHONDONTWRITEBYTECODE=1 python3 "$root/tools/test-workflow-policy.py"
PYTHONDONTWRITEBYTECODE=1 python3 "$root/tools/test-push-scope.py"
PYTHONDONTWRITEBYTECODE=1 python3 "$root/tools/test-version-stamp.py"
if command -v shellcheck > /dev/null 2>&1; then
    shellcheck -s sh "$root/git/hook/"* "$root/tools/"*.sh
fi

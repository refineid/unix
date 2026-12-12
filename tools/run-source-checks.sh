#!/bin/sh
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
# Keep this script 100% POSIX sh compatible.
#
# Run the source-only checks shared by the commit and push gates.
set -eu

root=$(git rev-parse --show-toplevel)
cd "$root"

cargo fmt --check
cargo run -q -p xtask -- check-magic-numbers
"$root/tools/verify-hygiene.sh"
PYTHONDONTWRITEBYTECODE=1 python3 "$root/tools/test-documentation-gate.py"
PYTHONDONTWRITEBYTECODE=1 python3 "$root/tools/test-workflow-policy.py"
if command -v shellcheck > /dev/null 2>&1; then
    shellcheck -s sh "$root/git/hook/"* "$root/tools/"*.sh
fi

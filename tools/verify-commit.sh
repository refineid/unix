#!/bin/sh
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
# Keep this script 100% POSIX sh compatible.
#
# Fast source checks for the pre-commit hook. The full floor runs in
# the pre-push gate via tools/verify-push.sh.
set -eu

root=$(git rev-parse --show-toplevel)
cd "$root"

if command -v brew > /dev/null 2>&1; then
    rustup_bin="$(brew --prefix rustup 2> /dev/null)/bin"
    if [ -d "$rustup_bin" ]; then
        PATH="$rustup_bin:$HOME/.cargo/bin:$PATH"
        export PATH
    fi
fi

PYTHONDONTWRITEBYTECODE=1 python3 "$root/tools/check-spdx-headers.py" --staged
sh "$root/tools/run-source-checks.sh" --staged
echo "pre-commit gates passed"

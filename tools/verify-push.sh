#!/bin/sh
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
# Keep this script 100% POSIX sh compatible.
#
# Full quality floor for the pre-push hook: formatting, magic-number policy,
# hygiene, tests, Clippy across every target with zero warnings, rustdoc with
# warnings denied, cargo audit, and cargo vet. Bypassing this gate is
# prohibited for every contributor, human or AI agent alike.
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

sh "$root/tools/run-source-checks.sh"
RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }-D warnings"
export RUSTFLAGS
cargo build --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p refineid-unix-pkcs11 --features pin-change --all-targets -- -D warnings
cargo test -p refineid-unix-pkcs11 --features pin-change
cargo clippy -p refineid-unix-pkcs11-local --features pin-change --all-targets -- -D warnings
cargo test -p refineid-unix-pkcs11-local --features pin-change
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
if command -v cargo-audit > /dev/null 2>&1; then
    cargo audit -D warnings
fi
if [ -d "$root/supply-chain" ] && command -v cargo-vet > /dev/null 2>&1; then
    cargo vet --locked
fi
git diff --exit-code --quiet || {
    echo "pre-push: working tree has unstaged modifications" >&2
    exit 1
}
echo "pre-push gates passed"

#!/bin/sh
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
# Keep this script 100% POSIX sh compatible.
#
# Smart quality gate for pre-push and release verification.
#
# Usage:
#   tools/verify-push.sh                            # full matrix (all lanes, collects all failures)
#   tools/verify-push.sh --full                     # full matrix (all lanes, collects all failures)
#   tools/verify-push.sh --base <rev> --head <rev>  # scoped to affected crates & lanes
#
# Bypassing this gate is prohibited for every contributor, human or AI agent alike.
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

mode_arg="--full"
base_rev=""
head_rev="HEAD"
while [ "$#" -gt 0 ]; do
    case "$1" in
        --full)
            mode_arg="--full"
            shift
            ;;
        --base)
            mode_arg="--scoped"
            base_rev="${2:-}"
            shift 2
            ;;
        --head)
            head_rev="${2:-HEAD}"
            shift 2
            ;;
        *)
            echo "verify-push: unknown argument '$1'" >&2
            exit 2
            ;;
    esac
done

if [ "$mode_arg" = "--scoped" ] && [ -n "$base_rev" ]; then
    scope_env=$(PYTHONDONTWRITEBYTECODE=1 python3 "$root/tools/push-scope.py" --root "$root" --base "$base_rev" --head "$head_rev")
else
    scope_env=$(PYTHONDONTWRITEBYTECODE=1 python3 "$root/tools/push-scope.py" --root "$root" --full)
fi
eval "$scope_env"

echo "pre-push scope: $SCOPE_MODE ($SCOPE_REASON)"

failed_lanes=""
run_lane() {
    label="$1"
    shift
    echo "=== $label ==="
    if "$@"; then
        return 0
    fi
    echo "FAILED: $label" >&2
    if [ -n "$failed_lanes" ]; then
        failed_lanes="${failed_lanes}
  - ${label}"
    else
        failed_lanes="  - ${label}"
    fi
    return 0
}

run_cargo_for_affected() {
    subcmd="$1"
    shift
    if [ "$RUN_ALL_CRATES" = "1" ] || [ -z "$AFFECTED_PACKAGES" ]; then
        cargo "$subcmd" --workspace "$@"
        return $?
    fi
    PYTHONDONTWRITEBYTECODE=1 python3 -c '
import os, sys
cmd = sys.argv[1]
pkgs = sys.argv[2].split()
args = ["cargo", cmd]
for pkg in pkgs:
    args.extend(["-p", pkg])
args.extend(sys.argv[3:])
os.execvp(args[0], args)
' "$subcmd" "$AFFECTED_PACKAGES" "$@"
}

if [ "$RUN_RUST" = "0" ]; then
    run_lane "source checks (meta-only)" sh "$root/tools/run-source-checks.sh" --meta-only
else
    if [ -n "$base_rev" ]; then
        run_lane "source checks" sh "$root/tools/run-source-checks.sh" --diff-base "$base_rev" --diff-head "$head_rev"
    else
        # The pre-push hook checks out the exact pushed tree for full runs.
        run_lane "source checks" sh "$root/tools/run-source-checks.sh" --diff-base HEAD --diff-head "$head_rev"
    fi

    # Keep RUSTFLAGS clean so Cargo reuses the warm dev/test cache; clippy -- -D warnings
    # enforces zero rustc + clippy warnings across all affected targets.
    run_lane "cargo test" run_cargo_for_affected test
    run_lane "cargo clippy" run_cargo_for_affected clippy --all-targets -- -D warnings

    if [ "$RUN_PKCS11_PIN_CHANGE" = "1" ]; then
        run_lane "clippy refineid-unix-pkcs11 (pin-change)" cargo clippy -p refineid-unix-pkcs11 --features pin-change --all-targets -- -D warnings
        run_lane "test refineid-unix-pkcs11 (pin-change)" cargo test -p refineid-unix-pkcs11 --features pin-change
    fi

    if [ "$RUN_PKCS11_LOCAL_PIN_CHANGE" = "1" ]; then
        run_lane "clippy refineid-unix-pkcs11-local (pin-change)" cargo clippy -p refineid-unix-pkcs11-local --features pin-change --all-targets -- -D warnings
        run_lane "test refineid-unix-pkcs11-local (pin-change)" cargo test -p refineid-unix-pkcs11-local --features pin-change
    fi

    if [ "$RUN_DOCS" = "1" ]; then
        run_cargo_doc() {
            RUSTDOCFLAGS="-D warnings" run_cargo_for_affected doc --no-deps
        }
        run_lane "cargo doc" run_cargo_doc
    fi

    if [ "$RUN_AUDIT" = "1" ] && command -v cargo-audit > /dev/null 2>&1; then
        run_lane "cargo audit" cargo audit -D warnings
    fi
    if [ "$RUN_VET" = "1" ] && [ -d "$root/supply-chain" ] && command -v cargo-vet > /dev/null 2>&1; then
        run_lane "cargo vet" cargo vet --locked
    fi
fi

if ! git diff --exit-code --quiet; then
    echo "pre-push: working tree has unstaged modifications" >&2
    if [ -n "$failed_lanes" ]; then
        failed_lanes="${failed_lanes}
  - clean working tree"
    else
        failed_lanes="  - clean working tree"
    fi
fi

if [ -n "$failed_lanes" ]; then
    echo "" >&2
    echo "pre-push FAILED in the following lanes:" >&2
    printf '%s\n' "$failed_lanes" >&2
    exit 1
fi

echo "pre-push gates passed ($SCOPE_MODE)"

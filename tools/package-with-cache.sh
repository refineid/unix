#!/bin/sh
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
# Run in a fresh Actions checkout. FreeBSD synchronizes the workspace
# with the runner, so hand off one tar file rather than a whole target tree.
set -eu
cd "$(dirname "$0")/.."
export LC_ALL=C
export CARGO_HOME="$PWD/target/cargo-home"
export CARGO_TARGET_DIR="$PWD/target"
mkdir -p target
{
    pwd
    rustc -vV
    cargo -V
    cc --version
    case "$(uname -s)" in
        FreeBSD)
            package=script/package-freebsd.sh
            pkg query -a '%n-%v' >target/packages
            sort target/packages
            ;;
        Linux)
            package=script/package-deb.sh
            dpkg-query -W
            ;;
        *) exit 1 ;;
    esac
} >target/environment

# A restored dependency may contain native code from a build script.
# Check the actual guest toolchain and libraries before unpacking it.
if [ -f cargo-cache/deps.tar ] && cmp -s target/environment cargo-cache/environment; then
    echo "Reusing Cargo dependencies"
    tar -xf cargo-cache/deps.tar
    "$package"
    exit 0
fi

echo "Building Cargo dependencies from scratch"
"$package"
[ "$PACKAGE_BUILD_EVENT" = workflow_dispatch ] || exit 0

# Remove every path package, including the pinned Core checkout. Only
# registry downloads, indexes and third-party build outputs go to Actions.
cargo tree --workspace --locked --offline --edges normal,build --prefix none --format '{p}' >target/tree
awk '$3 ~ /^\(\// {print $1}' target/tree >target/local-crates
sort -u target/local-crates >target/local-names
set --
while read -r name; do
    set -- "$@" --package "$name"
done <target/local-names
[ "$#" -gt 0 ]
cargo clean --release "$@"
mkdir -p cargo-cache
cp target/environment cargo-cache/environment
# Recent Cargo stores each dependency's outputs and fingerprints under
# build/. Older toolchains keep them in two sibling directories.
set -- target/release/build
for dir in target/release/.fingerprint target/release/deps; do
    if [ -d "$dir" ]; then
        set -- "$@" "$dir"
    fi
done
tar -cf cargo-cache/deps.tar target/cargo-home/registry/cache target/cargo-home/registry/index "$@"
echo ready >cargo-cache-ready

#!/bin/sh
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
# Keep this script 100% POSIX sh compatible.
#
# Advances the refineid/core Git submodule to origin/main, then refreshes
# Cargo.lock and settles any duplicated registry packages onto their
# already-locked lowest version so Cargo.lock does not oscillate between runs.
#
# Usage: tools/update-core.sh
# Set CARGO_NET_OFFLINE=true to keep the locked core revision.
set -eu
cd "$(git rev-parse --show-toplevel)"

if [ "${CARGO_NET_OFFLINE:-}" = "true" ]; then
    exit 0
fi

git submodule update --remote --quiet core
cargo update --quiet --workspace

duplicates() {
    awk '
        /^\[\[package\]\]/ { if (name != "" && registry) print name, version; name = ""; version = ""; registry = 0 }
        /^name = / { name = $3; gsub(/"/, "", name) }
        /^version = "/ { version = $3; gsub(/"/, "", version) }
        /^source = "registry\+/ { registry = 1 }
        END { if (name != "" && registry) print name, version }
    ' Cargo.lock | sort -k1,1 -k2,2V | awk '
        { seen[$1]++; if (seen[$1] == 1) lowest[$1] = $2 }
        END { for (name in seen) if (seen[name] > 1) print name "@" lowest[name] }
    ' | sort
}

pass=0
while [ "$pass" -lt 3 ]; do
    pass=$((pass + 1))
    before=$(cksum < Cargo.lock)
    specs=$(duplicates)
    for spec in $specs; do
        cargo update --quiet --offline --package "$spec" --precise "${spec#*@}" ||
            echo "update-core: could not settle $spec" >&2
    done
    [ "$(cksum < Cargo.lock)" = "$before" ] && break
done

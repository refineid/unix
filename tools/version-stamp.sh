#!/bin/sh
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
# Keep this script 100% POSIX sh compatible.

# Stamp the workspace version YY.M.D in Cargo.toml and Cargo.lock with
# the UTC day, so the version names the day the code last changed. The
# build number that completes the project version YY.M.D.B is taken at
# build time (crates/apdu/build.rs) and never committed.
#
# Usage: tools/version-stamp.sh

set -eu
cd "$(dirname "$0")/.."

IFS=' ' read -r year month day <<EOF
$(date -u '+%y %m %d')
EOF
today="${year}.${month#0}.${day#0}"
old=$(grep '^version = ' Cargo.toml | head -n 1 | cut -d '"' -f 2)
[ -n "$old" ] || { echo "version-stamp: no workspace version" >&2; exit 1; }

for component in "$year" "${month#0}" "${day#0}"; do
    case "$component" in
        ''|*[!0-9]*) echo "version-stamp: non-numeric component $component" >&2; exit 1 ;;
    esac
    [ "$component" -le 255 ] || {
        echo "version-stamp: component $component exceeds PKCS#11 byte range" >&2
        exit 1
    }
done

[ "$old" != "$today" ] || exit 0

awk -v version="$today" '
    /^version = "/ && !done { sub(/"[^"]*"/, "\"" version "\""); done=1 }
    { print }
' Cargo.toml > Cargo.toml.tmp.$$ && mv Cargo.toml.tmp.$$ Cargo.toml

awk -v old="$old" -v version="$today" '
    function flush_package(    i, line) {
        for (i = 0; i < count; i++) {
            line = lines[i]
            if (!has_source && line == "version = \"" old "\"") {
                line = "version = \"" version "\""
            }
            print line
        }
        in_package=0; count=0; has_source=0
    }
    /^\[\[package\]\]/ { in_package=1; count=0; has_source=0 }
    in_package {
        lines[count++] = $0
        if ($0 ~ /^source = /) has_source=1
        if ($0 == "") flush_package()
        next
    }
    { print }
    END { if (in_package) flush_package() }
' Cargo.lock > Cargo.lock.tmp.$$ && mv Cargo.lock.tmp.$$ Cargo.lock

printf 'version-stamp: %s -> %s\n' "$old" "$today"

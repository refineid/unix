#!/bin/sh
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
# Keep this script 100% POSIX sh compatible.

# Stamp the workspace version YY.M.D in Cargo.toml and Cargo.lock with
# the UTC day, so the version names the day the code last changed. Only
# workspace member packages are updated in Cargo.lock so path-dependency
# crates from the core submodule keep their own versions. The build
# number that completes the project version YY.M.D.B is taken at build
# time (crates/client/build.rs via core/crates/build-number) and never
# committed.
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

member_names=$(awk '
    /^\[workspace\]/ { in_ws=1; next }
    /^\[/ { in_ws=0 }
    in_ws && /^members[[:space:]]*=/ { in_members=1 }
    in_members {
        line = $0
        while (match(line, /"[^"]+"/)) {
            print substr(line, RSTART + 1, RLENGTH - 2)
            line = substr(line, RSTART + RLENGTH)
        }
        if ($0 ~ /\]/) in_members=0
    }
' Cargo.toml | while IFS= read -r member_dir; do
    if [ -f "$member_dir/Cargo.toml" ]; then
        awk -F'"' '/^name = "[^"]+"/ { print $2; exit }' "$member_dir/Cargo.toml"
    fi
done | tr '\n' '|')
member_names="|${member_names}"
[ "$member_names" != "|" ] || { echo "version-stamp: no workspace members found" >&2; exit 1; }

awk -v version="$today" '
    /^version = "/ && !done { sub(/"[^"]*"/, "\"" version "\""); done=1 }
    { print }
' Cargo.toml > Cargo.toml.tmp.$$ && mv Cargo.toml.tmp.$$ Cargo.toml

awk -v old="$old" -v version="$today" -v members="$member_names" '
    function flush_package(    i, line, is_member) {
        is_member = (pkg_name != "" && index(members, "|" pkg_name "|") > 0)
        for (i = 0; i < count; i++) {
            line = lines[i]
            if (is_member && !has_source && line == "version = \"" old "\"") {
                line = "version = \"" version "\""
            }
            print line
        }
        in_package=0; count=0; has_source=0; pkg_name=""
    }
    /^\[\[package\]\]/ { in_package=1; count=0; has_source=0; pkg_name="" }
    in_package {
        lines[count++] = $0
        if (pkg_name == "" && $0 ~ /^name = "[^"]+"$/) {
            pkg_name = $0
            sub(/^name = "/, "", pkg_name)
            sub(/"$/, "", pkg_name)
        }
        if ($0 ~ /^source = /) has_source=1
        if ($0 == "") flush_package()
        next
    }
    { print }
    END { if (in_package) flush_package() }
' Cargo.lock > Cargo.lock.tmp.$$ && mv Cargo.lock.tmp.$$ Cargo.lock

printf 'version-stamp: %s -> %s\n' "$old" "$today"

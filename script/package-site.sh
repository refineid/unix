#!/bin/sh
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
# Keep this script 100% POSIX sh compatible.
#
# Write the front page of the package site: the install commands for each
# repository, taken from Documentation/reference/packages.md so that there is
# one copy of them, the newest version each repository holds, and the expected
# signing key fingerprints/digests so users can verify downloaded keys. An
# empty repository or missing key fingerprint is an error: the page never
# publishes without packages and verifiable key metadata behind it.
#
# Usage: script/package-site.sh <site-dir>

set -eu

[ "$#" -eq 1 ] || { echo "usage: $0 <site-dir>" >&2; exit 2; }
SITE="$1"
DOC="$(dirname "$0")/../Documentation/reference/packages.md"
[ -d "$SITE" ] || { echo "error: no site directory $SITE" >&2; exit 1; }
[ -f "$DOC" ] || { echo "error: no $DOC" >&2; exit 1; }

# The first ```sh block after the given heading.
commands() {
    awk -v heading="$1" '
        $0 == heading { in_section = 1; next }
        in_section && !in_block && /^#/ { exit }
        in_section && /^```sh$/ { in_block = 1; next }
        in_block && /^```$/ { exit }
        in_block { print }
    ' "$DOC"
}

escape() {
    sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g'
}

newest() {
    # Versions sort by the day fields then the build number.
    printf '%s\n' "$@" | sort -t. -k1,1n -k2,2n -k3,3n -k4,4n | tail -n 1
}

ubuntu_version() {
    # The refineid package is architecture-independent (_all.deb).
    versions=""
    for deb in "$SITE"/ubuntu/pool/main/r/refineid/refineid_*.deb; do
        [ -f "$deb" ] || continue
        v="${deb##*/refineid_}"
        versions="$versions ${v%_*.deb}"
    done
    [ -n "$versions" ] || { echo "error: no refineid .deb under $SITE/ubuntu" >&2; exit 1; }
    # shellcheck disable=SC2086
    newest $versions
}

freebsd_version() {
    versions=""
    for pkg in "$SITE"/freebsd/*/All/refineid-*.pkg; do
        [ -f "$pkg" ] || continue
        v="${pkg##*/refineid-}"
        versions="$versions ${v%.pkg}"
    done
    [ -n "$versions" ] || { echo "error: no refineid .pkg under $SITE/freebsd" >&2; exit 1; }
    # shellcheck disable=SC2086
    newest $versions
}

ubuntu_fingerprint() {
    if [ -f "$SITE/ubuntu/refineid.asc.fingerprint" ]; then
        tr -d ' \t\r\n' < "$SITE/ubuntu/refineid.asc.fingerprint"
        return 0
    fi
    if [ -f "$SITE/ubuntu/refineid.asc" ] && command -v gpg >/dev/null 2>&1; then
        gpg --batch --show-keys --with-colons "$SITE/ubuntu/refineid.asc" \
            | awk -F: '$1 == "fpr" { print $10; exit }'
        return 0
    fi
    return 1
}

freebsd_pubkey_sha256() {
    if [ -f "$SITE/freebsd/refineid.pub.sha256" ]; then
        tr -d ' \t\r\n' < "$SITE/freebsd/refineid.pub.sha256"
        return 0
    fi
    if [ -f "$SITE/freebsd/refineid.pub" ]; then
        if command -v sha256sum >/dev/null 2>&1; then
            sha256sum "$SITE/freebsd/refineid.pub" | awk '{print $1}'
            return 0
        elif command -v openssl >/dev/null 2>&1; then
            openssl dgst -sha256 -r "$SITE/freebsd/refineid.pub" | awk '{print $1}'
            return 0
        fi
    fi
    return 1
}

ubuntu_commands="$(commands '### Ubuntu 26.04' | escape)"
freebsd_commands="$(commands '### FreeBSD 15' | escape)"
[ -n "$ubuntu_commands" ] || { echo "error: no Ubuntu commands in $DOC" >&2; exit 1; }
[ -n "$freebsd_commands" ] || { echo "error: no FreeBSD commands in $DOC" >&2; exit 1; }
# A plain assignment lets set -e see a failed helper; a pipe would hide it.
ubuntu_newest="$(ubuntu_version)"
freebsd_newest="$(freebsd_version)"
ubuntu_fpr="$(ubuntu_fingerprint)"
freebsd_sha256="$(freebsd_pubkey_sha256)"
[ -n "$ubuntu_fpr" ] || { echo "error: could not determine Ubuntu signing key fingerprint" >&2; exit 1; }
[ -n "$freebsd_sha256" ] || { echo "error: could not determine FreeBSD signing key SHA-256" >&2; exit 1; }

ubuntu_newest="$(printf '%s' "$ubuntu_newest" | escape)"
freebsd_newest="$(printf '%s' "$freebsd_newest" | escape)"
ubuntu_fpr="$(printf '%s' "$ubuntu_fpr" | escape)"
freebsd_sha256="$(printf '%s' "$freebsd_sha256" | escape)"

cat > "$SITE/index.html" <<HTML
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>RefineID packages</title>
<style>
body { font: 16px/1.5 system-ui, sans-serif; max-width: 44rem; margin: 2rem auto; padding: 0 1rem; color: #222; background: #fff; }
pre, code { background: #f4f4f4; }
pre { padding: 0.75rem 1rem; overflow-x: auto; }
code { padding: 0.1rem 0.3rem; word-break: break-all; }
h1 { font-size: 1.5rem; }
h2 { font-size: 1.15rem; margin-top: 2rem; }
@media (prefers-color-scheme: dark) { body { color: #ddd; background: #111; } pre, code { background: #1e1e1e; } }
</style>
</head>
<body>
<h1>RefineID packages</h1>
<p>Signed package repositories for the RefineID smart card software on Ubuntu and FreeBSD. Source, issues and the full installation notes are at <a href="https://github.com/refineid/unix">github.com/refineid/unix</a>.</p>
<p>Already installed? Keep the trusted key and change just the repository URL.
For a first installation, verify the key fingerprint or digest with the maintainer
through a separate trusted channel before adding the repository.</p>
<h2>Ubuntu 26.04</h2>
<p>Newest version: $ubuntu_newest</p>
<pre>$ubuntu_commands</pre>
<p>Key: <a href="ubuntu/refineid.asc">ubuntu/refineid.asc</a>.<br>OpenPGP fingerprint: <code>$ubuntu_fpr</code></p>
<h2>FreeBSD 15</h2>
<p>Newest version: $freebsd_newest</p>
<p>As root:</p>
<pre>$freebsd_commands</pre>
<p>Key: <a href="freebsd/refineid.pub">freebsd/refineid.pub</a>.<br>SHA-256 digest: <code>$freebsd_sha256</code></p>
</body>
</html>
HTML
echo "wrote $SITE/index.html"

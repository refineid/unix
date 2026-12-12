#!/bin/sh
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
# Keep this script 100% POSIX sh compatible.
#
# Build a signed package repository from every package in a directory.
#
#   ubuntu:  <site>/ubuntu with pool/main/r/refineid, dists/<suite>/main/
#            binary-<arch>/Packages{,.gz,.xz}, Release signed into InRelease
#            and Release.gpg, the public key <site>/ubuntu/refineid.asc, and
#            its OpenPGP fingerprint in <site>/ubuntu/refineid.asc.fingerprint.
#            Runs on Debian or Ubuntu (apt-ftparchive, gpg, gpgv).
#   freebsd: <site>/freebsd/<ABI>/All/*.pkg indexed by `pkg repo` and signed
#            with the RSA key, the public key <site>/freebsd/refineid.pub,
#            and its SHA-256 digest in <site>/freebsd/refineid.pub.sha256.
#            Runs on FreeBSD.
#
# Each repository is checked against its exported public key before the
# script returns.
#
# Usage:
#   script/package-repo.sh ubuntu  <secret-key.asc> <package-dir> <site-dir>
#   script/package-repo.sh freebsd <rsa-key.pem>    <package-dir> <site-dir>

set -eu

UBUNTU_SUITE="resolute"
APT_COMPONENT="main"
APT_ARCHITECTURES="amd64 arm64"
APT_POOL="pool/main/r/refineid"
REPO_LABEL="RefineID"

usage() {
    echo "usage: $0 ubuntu|freebsd <key> <package-dir> <site-dir>" >&2
    exit 2
}

[ "$#" -eq 4 ] || usage
KIND="$1"
KEY="$2"
INCOMING="$3"
SITE="$4"
[ -f "$KEY" ] || { echo "error: no key file $KEY" >&2; exit 1; }
[ -d "$INCOMING" ] || { echo "error: no package directory $INCOMING" >&2; exit 1; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT INT TERM

ubuntu_repo() {
    root="$SITE/ubuntu"
    rm -rf "$root"
    mkdir -p "$root/$APT_POOL"
    found=0
    for deb in "$INCOMING"/*.deb; do
        [ -f "$deb" ] || continue
        cp "$deb" "$root/$APT_POOL/"
        found=1
    done
    [ "$found" -eq 1 ] || { echo "error: no .deb in $INCOMING" >&2; exit 1; }

    GNUPGHOME="$WORK/gnupg"
    export GNUPGHOME
    install -d -m 700 "$GNUPGHOME"
    gpg --batch --quiet --import "$KEY"
    fingerprint="$(gpg --batch --with-colons --list-secret-keys \
        | awk -F: '$1 == "fpr" { print $10; exit }')"
    [ -n "$fingerprint" ] || { echo "error: $KEY holds no secret key" >&2; exit 1; }

    dists="dists/$UBUNTU_SUITE"
    for arch in $APT_ARCHITECTURES; do
        dir="$dists/$APT_COMPONENT/binary-$arch"
        mkdir -p "$root/$dir"
        (cd "$root" && apt-ftparchive --arch "$arch" packages "$APT_POOL") \
            > "$root/$dir/Packages"
        gzip -9nk "$root/$dir/Packages"
        xz -9k "$root/$dir/Packages"
    done

    (cd "$root" && apt-ftparchive \
        -o APT::FTPArchive::Release::Origin="$REPO_LABEL" \
        -o APT::FTPArchive::Release::Label="$REPO_LABEL" \
        -o APT::FTPArchive::Release::Suite="$UBUNTU_SUITE" \
        -o APT::FTPArchive::Release::Codename="$UBUNTU_SUITE" \
        -o APT::FTPArchive::Release::Architectures="$APT_ARCHITECTURES" \
        -o APT::FTPArchive::Release::Components="$APT_COMPONENT" \
        release "$dists") > "$WORK/Release"
    mv "$WORK/Release" "$root/$dists/Release"
    gpg --batch --yes --local-user "$fingerprint" --clearsign \
        --output "$root/$dists/InRelease" "$root/$dists/Release"
    gpg --batch --yes --local-user "$fingerprint" --detach-sign --armor \
        --output "$root/$dists/Release.gpg" "$root/$dists/Release"
    gpg --batch --export --armor "$fingerprint" > "$root/refineid.asc"
    printf '%s\n' "$fingerprint" > "$root/refineid.asc.fingerprint"

    gpg --batch --dearmor < "$root/refineid.asc" > "$WORK/public.gpg"
    gpgv --keyring "$WORK/public.gpg" "$root/$dists/InRelease"
    gpgv --keyring "$WORK/public.gpg" "$root/$dists/Release.gpg" "$root/$dists/Release"
    echo "Ubuntu repository: $root (signing key $fingerprint)"
}

freebsd_repo() {
    root="$SITE/freebsd"
    rm -rf "$root"
    mkdir -p "$root"
    found=0
    for package in "$INCOMING"/*.pkg; do
        [ -f "$package" ] || continue
        abi="$(pkg query -F "$package" '%q')"
        mkdir -p "$root/$abi/All"
        cp "$package" "$root/$abi/All/"
        found=1
    done
    [ "$found" -eq 1 ] || { echo "error: no .pkg in $INCOMING" >&2; exit 1; }

    openssl rsa -in "$KEY" -pubout -out "$root/refineid.pub" 2>/dev/null
    pubkey_sha256="$(openssl dgst -sha256 -r "$root/refineid.pub" | awk '{print $1}')"
    [ -n "$pubkey_sha256" ] || { echo "error: could not hash $root/refineid.pub" >&2; exit 1; }
    printf '%s\n' "$pubkey_sha256" > "$root/refineid.pub.sha256"

    for dir in "$root"/*/; do
        pkg repo -q "${dir%/}" "$KEY"
    done

    # pkg update drops a repository whose signature fails and still exits
    # zero, so the check is that the signed catalogue lists packages.
    abi="$(pkg config ABI)"
    [ -d "$root/$abi" ] || { echo "error: no $abi packages to check" >&2; exit 1; }
    mkdir -p "$WORK/repos" "$WORK/db" "$WORK/cache"
    printf '%s: { url: "file://%s", signature_type: "pubkey", pubkey: "%s", enabled: yes }\n' \
        "$REPO_LABEL" "$(cd "$root/$abi" && pwd)" "$(cd "$root" && pwd)/refineid.pub" \
        > "$WORK/repos/refineid.conf"
    pkg -o PKG_DBDIR="$WORK/db" -o PKG_CACHEDIR="$WORK/cache" \
        -o REPOS_DIR="$WORK/repos" update -q -f
    listed="$(pkg -o PKG_DBDIR="$WORK/db" -o PKG_CACHEDIR="$WORK/cache" \
        -o REPOS_DIR="$WORK/repos" rquery -r "$REPO_LABEL" '%n-%v' || true)"
    [ -n "$listed" ] || { echo "error: $root/$abi does not verify with refineid.pub" >&2; exit 1; }
    printf '%s\n' "$listed"
    echo "FreeBSD repository: $root (pubkey sha256 $pubkey_sha256)"
}

case "$KIND" in
    ubuntu) ubuntu_repo ;;
    freebsd) freebsd_repo ;;
    *) usage ;;
esac

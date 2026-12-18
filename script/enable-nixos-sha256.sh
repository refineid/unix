#!/bin/sh
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
# Keep this script 100% POSIX sh compatible.
#
# One-command NixOS setup for native SHA-256 Git support (Nix 2.37.0pre from
# NixOS/nix#16997 + nixpkgs fetchgit/fetchFromGitHub/nix-prefetch-git overlay)
# and declarative RefineID installation straight from GitHub:
#   git+https://github.com/refineid/unix?submodules=1
#
# Usage:
#   script/enable-nixos-sha256.sh [--sha256-only] [TARGET]
#
# TARGET defaults to "local" when run on a NixOS host, or "root@nixos" if
# reachable over SSH (StrictHostKeyChecking=yes). Also works standalone on a
# fresh NixOS machine without a checkout (fetches nix/sha256-git*.nix over
# HTTPS from refineid/unix main).

set -eu

RAW_BASE="https://raw.githubusercontent.com/refineid/unix/main/nix"
REFINEID_FLAKE="git+https://github.com/refineid/unix?submodules=1"
SHA256_ONLY=""
TARGET=""

while [ "$#" -gt 0 ]; do
    case "$1" in
        --sha256-only)
            SHA256_ONLY="1"
            shift
            ;;
        -h|--help)
            sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        -*)
            echo "error: unknown option: $1" >&2
            exit 1
            ;;
        *)
            if [ -n "$TARGET" ]; then
                echo "error: unexpected argument: $1" >&2
                exit 1
            fi
            TARGET="$1"
            shift
            ;;
    esac
done

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." 2>/dev/null && pwd || true)"
LOCAL_NIX_DIR=""
if [ -n "$REPO_ROOT" ] \
    && [ -f "$REPO_ROOT/nix/sha256-git.nix" ] \
    && [ -f "$REPO_ROOT/nix/sha256-git-overlay.nix" ]; then
    LOCAL_NIX_DIR="$REPO_ROOT/nix"
fi

ssh_exec() {
    host="$1"
    shift
    ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=15 "$host" "$@"
}

if [ -z "$TARGET" ]; then
    if [ -f /etc/NIXOS ]; then
        TARGET="local"
    elif ssh_exec root@nixos "true" 2>/dev/null; then
        TARGET="root@nixos"
    else
        echo "error: no target specified and neither local NixOS nor root@nixos is reachable" >&2
        echo "usage: $0 [--sha256-only] [TARGET]" >&2
        exit 1
    fi
elif [ "$TARGET" != "local" ] && [ "$TARGET" = "${TARGET#*@}" ]; then
    TARGET="root@$TARGET"
fi

run_sudo() {
    if [ "$TARGET" = "local" ]; then
        if [ "$(id -u)" -eq 0 ]; then
            sh -c "$1"
        else
            sudo sh -c "$1"
        fi
    else
        ssh_exec "$TARGET" "$1"
    fi
}

install_file() {
    name="$1"
    dest="/etc/nixos/$name"
    if [ -n "$LOCAL_NIX_DIR" ]; then
        if [ "$TARGET" = "local" ]; then
            if [ "$(id -u)" -eq 0 ]; then
                cp "$LOCAL_NIX_DIR/$name" "$dest"
                chmod 644 "$dest"
            else
                sudo cp "$LOCAL_NIX_DIR/$name" "$dest"
                sudo chmod 644 "$dest"
            fi
        else
            ssh_exec "$TARGET" "cat > '$dest' && chmod 644 '$dest'" < "$LOCAL_NIX_DIR/$name"
        fi
    else
        run_sudo "curl --proto '=https' --tlsv1.2 -fsSL '${RAW_BASE}/${name}' -o '${dest}' && chmod 644 '${dest}'"
    fi
}

echo "== Enabling native SHA-256 Git support on NixOS ($TARGET) =="

# 1. Install the SHA-256 Nix + nixpkgs overlay modules into /etc/nixos/
echo "-> Installing /etc/nixos/sha256-git.nix and /etc/nixos/sha256-git-overlay.nix..."
install_file "sha256-git-overlay.nix"
install_file "sha256-git.nix"

# 2. Import ./sha256-git.nix in /etc/nixos/configuration.nix
echo "-> Ensuring ./sha256-git.nix is imported in /etc/nixos/configuration.nix..."
run_sudo '
if [ ! -f /etc/nixos/configuration.nix ]; then
    echo "error: /etc/nixos/configuration.nix not found" >&2
    exit 1
fi
if ! grep -q "sha256-git\.nix" /etc/nixos/configuration.nix; then
    sed -i -e "s|^\([[:space:]]*\)\./hardware-configuration\.nix|&\n\1./sha256-git.nix|" /etc/nixos/configuration.nix
fi
'

# 3. Stage 1: Switch Nix + nixpkgs fetchgit/nix-prefetch-git to native SHA-256
# Works even from stock SHA-1 Nix 2.34 because NixOS/nix is a SHA-1 repo.
echo "-> Stage 1: Rebuilding NixOS with native SHA-256 Nix and nixpkgs overlay..."
run_sudo 'NIX_CONFIG="experimental-features = nix-command flakes" nixos-rebuild switch'

# 4. Purge any stale SHA-1 gitv3 cache entries created before upgrading Nix
echo "-> Clearing any stale SHA-1 Nix gitv3 cache entries for refineid..."
run_sudo '
for cfg in /root/.cache/nix/gitv3/*/config; do
    [ -f "$cfg" ] || continue
    if grep -q "github\.com/refineid/" "$cfg" && ! grep -q "objectformat = sha256" "$cfg"; then
        dir="$(dirname "$cfg")"
        rm -rf "$dir" "${dir}.lock"
    fi
done
'

if [ -z "$SHA256_ONLY" ]; then
    # 5. Stage 2: Enable/switch RefineID to native SHA-256 git+https:// flake
    echo "-> Stage 2: Configuring RefineID via ${REFINEID_FLAKE}..."
    run_sudo "
sed -i \
    -e 's|github:refineid/refineid-unix|${REFINEID_FLAKE}|g' \
    -e 's|path:/etc/nixos/refineid-unix|${REFINEID_FLAKE}|g' \
    /etc/nixos/configuration.nix
if ! grep -q 'refineid/unix' /etc/nixos/configuration.nix; then
    sed -i -e 's|^\\([[:space:]]*\\)\\./sha256-git\\.nix|&\\n\\1((builtins.getFlake \"${REFINEID_FLAKE}\").nixosModules.default)|' /etc/nixos/configuration.nix
fi
if ! grep -q 'programs\\.refineid\\.enable' /etc/nixos/configuration.nix; then
    sed -i -e 's|^}\$|  programs.git.enable = true;\\n  programs.refineid.enable = true;\\n  nix.settings.keep-outputs = true;\\n}|' /etc/nixos/configuration.nix
fi
"
    echo "-> Stage 2: Rebuilding NixOS with RefineID straight from GitHub (SHA-256 + submodules)..."
    run_sudo 'NIX_CONFIG="tarball-ttl = 0" nixos-rebuild switch'
fi

# 6. Verify installed versions and services
echo "-> Verifying installation..."
run_sudo "
nix --version
command -v nix-prefetch-git
if [ -z '${SHA256_ONLY}' ]; then
    /run/current-system/sw/bin/refineid --version
    systemctl is-active pcscd.socket >/dev/null && echo 'pcscd.socket: active'
fi
"

echo "== Native SHA-256 Git support ready on NixOS ($TARGET) =="

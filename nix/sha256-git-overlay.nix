# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#
# Nixpkgs overlay adding native SHA-256 Git repository support to
# `fetchgit`, `fetchFromGitHub` (when delegating to `fetchgit`), and
# `nix-prefetch-git`. Patches nixpkgs's own `nix-prefetch-git` script in
# pure Nix (`builtins.toFile` + `builtins.replaceStrings`) so there are no
# bootstrap derivation cycles and no vendored copies of nixpkgs code.
final: prev:
let
  origScript = builtins.readFile (prev.path + "/pkgs/build-support/fetchgit/nix-prefetch-git");
  alreadySupported = builtins.match ".*--object-format.*" origScript != null;

  oldInit = ''
    init_remote(){
        local url=$1
        clean_git init --initial-branch=master
        clean_git remote add origin "$url"
        if [ -n "$sparseCheckout" ]; then
            git config remote.origin.partialclonefilter "blob:none"
            echo "$sparseCheckout" | git sparse-checkout set --stdin ''${nonConeMode:+--no-cone}
        fi
        ( [ -n "$http_proxy" ] && clean_git config --global http.proxy "$http_proxy" ) || true
        local proxy_pairs i
        read -a proxy_pairs <<< "''${FETCHGIT_HTTP_PROXIES:-}"
        for ((i = 1; i < ''${#proxy_pairs[@]}; i += 2)); do
            clean_git config --global "http.''${proxy_pairs[$i - 1]}.proxy" "''${proxy_pairs[$i]}"
        done
    }'';

  newInit = ''
    detect_object_format(){
        local url="$1"
        local hash="$2"
        if [[ ''${#hash} -eq 64 && "$hash" =~ ^[0-9a-fA-F]{64}$ ]]; then
            echo "sha256"
            return 0
        elif [[ ''${#hash} -eq 40 && "$hash" =~ ^[0-9a-fA-F]{40}$ ]]; then
            echo "sha1"
            return 0
        fi
        local first_oid=""
        read -r first_oid _ < <(git ls-remote "$url" 2>/dev/null || true) || true
        if [[ ''${#first_oid} -eq 64 && "$first_oid" =~ ^[0-9a-fA-F]{64}$ ]]; then
            echo "sha256"
        else
            echo "sha1"
        fi
    }

    init_remote(){
        local url=$1
        local hash=''${2:-}
        ( [ -n "$http_proxy" ] && clean_git config --global http.proxy "$http_proxy" ) || true
        local proxy_pairs i
        read -a proxy_pairs <<< "''${FETCHGIT_HTTP_PROXIES:-}"
        for ((i = 1; i < ''${#proxy_pairs[@]}; i += 2)); do
            clean_git config --global "http.''${proxy_pairs[$i - 1]}.proxy" "''${proxy_pairs[$i]}"
        done
        local object_format
        object_format=$(detect_object_format "$url" "$hash")
        clean_git init --object-format="$object_format" --initial-branch=master
        clean_git remote add origin "$url"
        if [ -n "$sparseCheckout" ]; then
            git config remote.origin.partialclonefilter "blob:none"
            echo "$sparseCheckout" | git sparse-checkout set --stdin ''${nonConeMode:+--no-cone}
        fi
    }'';

  oldInitCall = "    # Initialize the repository.\n    init_remote \"$url\"";

  newInitCall = "    # Initialize the repository.\n    init_remote \"$url\" \"$hash\"";

  oldDet = ''
    make_deterministic_repo(){
        local repo="$1"

        # run in sub-shell to not touch current working directory
        (
        cd "$repo"
        # Remove files that contain timestamps or otherwise have non-deterministic
        # properties.
        if [ -f .git ]; then
            local dotgit_content=$(<.git)
            local dotgit_dir="''${dotgit_content#gitdir: }"
        else
            local dotgit_dir=".git"
        fi
        pushd "$dotgit_dir" >/dev/null
            rm -rf logs/ hooks/ index FETCH_HEAD ORIG_HEAD refs/remotes/origin/HEAD config
        popd >/dev/null
        # Remove all remote branches.
        git branch -r | while read -r branch; do
            clean_git branch -rD "$branch"
        done

        # Remove tags not reachable from HEAD. If we're exactly on a tag, don't
        # delete it.
        maybe_tag=$(git tag --points-at HEAD)
        git tag --contains HEAD | while read -r tag; do
            if [ "$tag" != "$maybe_tag" ]; then
                clean_git tag -d "$tag"
            fi
        done

        # Do a full repack. Must run single-threaded, or else we lose determinism.
        clean_git config pack.threads 1
        clean_git repack -A -d -f
        rm -f "$dotgit_dir/config"

        # Garbage collect unreferenced objects.'';

  newDet = ''
    write_minimal_object_format_config(){
        local cfg="$1"
        local fmt="$2"
        if [ "$fmt" != "sha1" ]; then
            printf '[core]\n\trepositoryformatversion = 1\n[extensions]\n\tobjectformat = %s\n' "$fmt" > "$cfg"
        fi
    }

    make_deterministic_repo(){
        local repo="$1"

        # run in sub-shell to not touch current working directory
        (
        cd "$repo"
        local object_format
        object_format=$(git rev-parse --show-object-format)
        # Remove files that contain timestamps or otherwise have non-deterministic
        # properties.
        if [ -f .git ]; then
            local dotgit_content=$(<.git)
            local dotgit_dir="''${dotgit_content#gitdir: }"
        else
            local dotgit_dir=".git"
        fi
        pushd "$dotgit_dir" >/dev/null
            rm -rf logs/ hooks/ index FETCH_HEAD ORIG_HEAD refs/remotes/origin/HEAD config
        popd >/dev/null
        write_minimal_object_format_config "$dotgit_dir/config" "$object_format"
        # Remove all remote branches.
        git branch -r | while read -r branch; do
            clean_git branch -rD "$branch"
        done

        # Remove tags not reachable from HEAD. If we're exactly on a tag, don't
        # delete it.
        maybe_tag=$(git tag --points-at HEAD)
        git tag --contains HEAD | while read -r tag; do
            if [ "$tag" != "$maybe_tag" ]; then
                clean_git tag -d "$tag"
            fi
        done

        # Do a full repack. Must run single-threaded, or else we lose determinism.
        clean_git config pack.threads 1
        clean_git repack -A -d -f
        rm -f "$dotgit_dir/config"
        write_minimal_object_format_config "$dotgit_dir/config" "$object_format"

        # Garbage collect unreferenced objects.'';

  patchedText = builtins.replaceStrings
    [ oldInit oldInitCall oldDet ]
    [ newInit newInitCall newDet ]
    origScript;

  patchedNixPrefetchGit =
    assert prev.lib.assertMsg (
      builtins.match ".*detect_object_format.*" patchedText != null
      && builtins.match ".*init_remote \"\\$url\" \"\\$hash\".*" patchedText != null
      && builtins.match ".*write_minimal_object_format_config.*" patchedText != null
    ) "sha256-git-overlay: nixpkgs nix-prefetch-git layout changed; update anchors in nix/sha256-git-overlay.nix";
    builtins.toFile "nix-prefetch-git-sha256" patchedText;

  wrapFetchgit =
    base:
    if base ? __sha256Patched then
      base
    else
      base
      // {
        __sha256Patched = true;
        __functor =
          self: args:
          (base args).overrideAttrs {
            fetcher = patchedNixPrefetchGit;
          };
        extendDrvArgs =
          finalAttrs: args:
          (base.extendDrvArgs finalAttrs args)
          // {
            fetcher = patchedNixPrefetchGit;
          };
        override = oargs: wrapFetchgit (base.override oargs);
      };
in
{
  fetchgit = if alreadySupported then prev.fetchgit else wrapFetchgit prev.fetchgit;

  nix-prefetch-git =
    if alreadySupported then
      prev.nix-prefetch-git
    else
      prev.nix-prefetch-git.overrideAttrs (old: {
        installPhase =
          old.installPhase
          + ''
            install -m 755 ${patchedNixPrefetchGit} $out/bin/.nix-prefetch-git-wrapped
          '';
      });
}

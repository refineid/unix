# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#
# NixOS module enabling native SHA-256 Git repository support across
# Nix (flakes, git+https://, github:, local git repos with submodules)
# and Nixpkgs (fetchgit, fetchFromGitHub, nix-prefetch-git).
{
  lib,
  options,
  pkgs,
  ...
}:
let
  overlayFile = ./sha256-git-overlay.nix;
  # NixOS/nix#16997 (libgit2 2.0 rc + SHA-256 Git object format support).
  sha256NixRev = "442b71e6e775fca1059856993c8c5864aa278620";
in
{
  nix.package = lib.mkDefault (
    (builtins.getFlake "github:NixOS/nix/${sha256NixRev}").packages.${pkgs.stdenv.hostPlatform.system}.nix
  );

  nix.settings.experimental-features = lib.mkDefault [
    "nix-command"
    "flakes"
  ];

  nixpkgs.overlays = [ (import overlayFile) ];

  nix.nixPath = lib.mkDefault (
    options.nix.nixPath.default ++ [ "nixpkgs-overlays=${overlayFile}" ]
  );

  environment.systemPackages = [ pkgs.nix-prefetch-git ];
}

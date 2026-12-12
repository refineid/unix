#!/bin/sh
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
# Keep this script 100% POSIX sh compatible.
#
# Enable this repository's shared git hooks (one-time, per clone).
set -eu

root=$(git rev-parse --show-toplevel)
chmod +x "$root/git/hook/"* "$root/tools/"*.sh
git -C "$root" config core.hooksPath git/hook
echo "git hooks enabled: core.hooksPath = git/hook"

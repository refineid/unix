#!/bin/sh
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
# Keep this script 100% POSIX sh compatible.
#
# Report agent worktree health, and with --clean remove only what is
# provably done. See Documentation/policy/working-method.md.
#
# Usage:
#
#   ./tools/agent-housekeeping.sh [--clean]
#
# Without flags the script only reports. With --clean it removes worktrees
# whose branch is merged into main, whose tree is clean, and that hold no
# unpushed commits, then deletes the merged branch. A branch counts as
# merged when main contains it by ancestry, or when every one of its
# changes is already in main by patch: each commit on its own, or the
# branch's whole diff as one squash. A live claim is tested first, so a
# fresh or dirty worktree is never removed even when its branch is merged.
# Anything else -- uncommitted changes, unpushed commits, or an unmerged
# branch -- is reported with its latest commit message and never destroyed.

set -eu

clean=0
if [ "${1:-}" = "--clean" ]; then
  clean=1
elif [ $# -gt 0 ]; then
  echo "usage: ./tools/agent-housekeeping.sh [--clean]" >&2
  exit 2
fi

repo=$(git rev-parse --show-toplevel)
cd "${repo}"
git worktree prune
primary=$(git worktree list --porcelain | sed -n 's/^worktree //p' | head -n 1)
# Worktrees belong in wt/ beside the primary checkout (AGENTS.md).
wt_root="$(cd "${primary}/.." && pwd -P)/wt"

stale_after_seconds=86400
now=$(date +%s)

# Print how main contains the branch, or nothing when it does not. Any
# probe that fails prints nothing, so the branch is kept.
merged_by() {
  _mb_branch="$1"
  if git merge-base --is-ancestor "${_mb_branch}" main 2>/dev/null; then
    echo "ancestry"
    return
  fi
  _mb_cherry=$(git cherry main "${_mb_branch}" 2>/dev/null) || return 0
  if [ -n "${_mb_cherry}" ] && ! printf '%s\n' "${_mb_cherry}" | grep -q '^+'; then
    echo "patch"
    return
  fi
  # The branch's whole diff as one squash, compared by patch ID against
  # each commit main gained since the branch forked.
  _mb_base=$(git merge-base main "${_mb_branch}" 2>/dev/null) || return 0
  _mb_squash_id=$(git diff --no-color --no-ext-diff "${_mb_base}" "${_mb_branch}" 2>/dev/null \
    | git patch-id --stable | cut -d ' ' -f 1) || return 0
  [ -n "${_mb_squash_id}" ] || return 0
  _mb_main_ids=$(git log -p --no-merges --no-color --no-ext-diff "${_mb_base}..main" 2>/dev/null \
    | git patch-id --stable | cut -d ' ' -f 1) || return 0
  if printf '%s\n' "${_mb_main_ids}" | grep -qxF "${_mb_squash_id}"; then
    echo "squash"
  fi
}

file_mtime() {
  if stat -c %Y "$1" >/dev/null 2>&1; then
    stat -c %Y "$1"
  else
    stat -f %m "$1"
  fi
}

path=""
{ git worktree list --porcelain; printf '\n'; } | while IFS= read -r line; do
  case "${line}" in
    worktree\ *)
      path="${line#worktree }"
      ;;
    branch\ *)
      ;;
    bare)
      path=""
      ;;
    "")
      if [ -n "${path}" ] && [ "${path}" != "${primary}" ]; then
        if ! branch=$(git -C "${path}" rev-parse --abbrev-ref HEAD 2>/dev/null); then
          echo "--- ${path}"
          echo "  verdict: REVIEW (not a readable checkout)"
          echo
          path=""
          continue
        fi
        merged_test="$(merged_by "${branch}")"
        merged="no"
        if [ -n "${merged_test}" ]; then
          merged="yes (${merged_test})"
        fi
        dirty="no"
        if [ -n "$(git -C "${path}" status --porcelain 2>/dev/null)" ]; then
          dirty="yes"
        fi
        branch_commits="$(git -C "${path}" rev-list --count "main..${branch}" 2>/dev/null || echo "0")"
        if git -C "${path}" rev-parse --abbrev-ref "${branch}@{upstream}" >/dev/null 2>&1; then
          unpushed="$(git -C "${path}" rev-list --count "${branch}@{upstream}..${branch}" 2>/dev/null || echo "?")"
        elif [ -n "${merged_test}" ]; then
          unpushed="0"
        else
          unpushed="${branch_commits}"
        fi

        tree_mtime=$(file_mtime "${path}")
        last_commit_time=0
        if [ "${branch_commits}" -gt 0 ]; then
          last_commit_time=$(git -C "${path}" log -1 --format=%ct 2>/dev/null || echo "0")
          latest_subject=$(git -C "${path}" log -1 --format=%s 2>/dev/null || true)
        else
          latest_subject="(no commits on branch yet)"
        fi

        if [ "${last_commit_time}" -gt "${tree_mtime}" ]; then
          latest_activity="${last_commit_time}"
        else
          latest_activity="${tree_mtime}"
        fi
        age=$((now - latest_activity))
        if [ "${age}" -gt "${stale_after_seconds}" ]; then
          activity="stale (${age}s since activity)"
        else
          activity="fresh (${age}s since activity)"
        fi

        size="$(du -sh "${path}" 2>/dev/null | cut -f1)"
        echo "--- ${path} [${size}]"
        case "${path}" in
          "${wt_root}/"*) ;;
          *) echo "  policy: NON-COMPLIANT (worktree must live under ${wt_root}/)" ;;
        esac
        echo "  branch: ${branch} (merged: ${merged}, dirty: ${dirty}, unpushed: ${unpushed})"
        echo "  activity: ${activity}"
        [ -n "${latest_subject}" ] && echo "  latest: ${latest_subject}"
        is_fresh=0
        case "${activity}" in
          fresh*) is_fresh=1 ;;
        esac
        if [ "${is_fresh}" -eq 1 ] || [ "${dirty}" = "yes" ]; then
          echo "  verdict: KEEP (live claim)"
        elif [ -n "${merged_test}" ] && [ "${dirty}" = "no" ] && [ "${unpushed}" = "0" ]; then
          if [ "${clean}" = "1" ]; then
            git worktree remove "${path}"
            # A squash-merged branch is not an ancestor of main, so -d
            # refuses it; merged_by has already shown its content is in main.
            git branch -D "${branch}"
            echo "  verdict: REMOVED (worktree ${path}, branch ${branch})"
          else
            echo "  verdict: REMOVE (rerun with --clean)"
          fi
        else
          echo "  verdict: REVIEW (needs an owner decision)"
        fi
        echo
      fi
      path=""
      ;;
  esac
done

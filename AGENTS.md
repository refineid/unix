# unix

Unix (Linux and BSD) CLI, GUI, and PKCS#11 integration for national
electronic identity cards, built directly on
[`refineid/core`](https://github.com/refineid/core).

## Required reading

Read the canonical policies in `refineid/core` before making changes:

- [working-method.md](https://github.com/refineid/core/blob/main/Documentation/policy/working-method.md)
- [refinement-types.md](https://github.com/refineid/core/blob/main/Documentation/policy/refinement-types.md)
- [stpa.md](https://github.com/refineid/core/blob/main/Documentation/policy/stpa.md)
- [credential-custody.md](https://github.com/refineid/core/blob/main/Documentation/security/credential-custody.md)
- [certificate-custody.md](https://github.com/refineid/core/blob/main/Documentation/security/certificate-custody.md)

## Hard stops (zero exceptions)

- **No credential transport in production:** PIN1, PIN2, PUK, and CAN
  never travel over any network (hosts use
  `CKF_PROTECTED_AUTHENTICATION_PATH`).
- **Zero credential logging:** never log or format PIN1, PIN2, PUK, CAN,
  candidate lengths, non-digit bytes, or offsets anywhere. Debug builds
  report type/case names only through `refineid-dev-errors` (`syslog(3)`
  + GUI Errors window); release builds compile none of it.
- **Single trust root:** trust originates strictly from the verified EU
  Trusted Lists (`trusted-lists/` cache, bootstrapped from the pinned EU
  Official Journal LOTL signers in `core`). Never bundle national CAs or
  persist on-card CA/root certificates to disk.
- **Public repo hygiene:** never put credentials, personal data,
  persistent device IDs, real MACs/IPs, real readers/ATRs
  (`Synthetic Card Reader` / `3b00`), private paths, or private repo
  names in code, fixtures, commits, PRs, issues, logs, or screenshots.
- **No gate bypass:** enable hooks once (`sh tools/install-hooks.sh`,
  `git config core.hooksPath git/hook`); never `--no-verify` or weaken
  checks.

## Engineering and CLI

- **CLI contract** ([command-line.md](Documentation/architecture/command-line.md)):
  `refineid` lists everyday commands, `refineid expert` advanced ones;
  unambiguous prefixes work; silent on success (`-v`/`--verbose` for
  detail, `-V`/`--version` only for version, no banners); keep
  `refineid(1)`, help text, `cli/completion.rs`, and
  `packaging/zsh/_refineid` in sync.
- **Floor (warnings denied):** `cargo fmt --check`, `cargo build`,
  `cargo test`, `cargo clippy --all-targets -- -D warnings`,
  `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps`,
  `cargo run -q -p xtask -- check-magic-numbers`, `cargo audit -D warnings`,
  and `cargo vet --locked`. Safe Rust only outside FFI boundaries;
  `rust-toolchain.toml` stays `stable`; `core` git deps track `main`.
- **No backwards compatibility:** delete replaced code, APIs, and formats
  in the same change. Comments and docs state present behavior only.

## Commits, branching, and review

- **Identity & messages:** Author and Committer must be
  `Petri Koistinen <petri.koistinen@refineid.fi>`. Imperative commits,
  no trailers or AI attribution. New and touched source and script files
  carry yearless `Copyright Petri Koistinen` and
  `SPDX-License-Identifier: Apache-2.0` (enforced on commit, push, and CI
  by `tools/touched-files-gate.py`).
- **Branching:** small, low-risk edits may commit directly to `main` once
  `git/hook/` passes. Features, risky changes, or parallel work use a
  worktree under `~/rid/wt/unix-<topic>` and a squash-merged PR.

# RefineID for Unix

**Refined Electronic Identification.**

Open Source middleware for Finnish FINEID (citizen and organizational) and
Estonian eID smart cards on Linux and BSD, built directly on
[`refineid/core`](https://github.com/refineid/core) from public
specifications. Canonical protocol specifications are indexed in
[`core/Documentation/reference/specifications.md`](https://github.com/refineid/core/blob/main/Documentation/reference/specifications.md);
Unix-specific citations live in
[`Documentation/reference/references.md`](Documentation/reference/references.md).

This repository ships three user-facing components:

- **`refineid`** — command-line tool: card readout, eMRTD inspection,
  [Android NFC diagnostics](Documentation/architecture/command-line.md#android-nfc-inspection),
  PIN management, qualified document signing (PAdES / CAdES / ASiC-E with
  RFC 3161 timestamps and EU Trusted List validation), revocation checks,
  [SCS localhost bridge](Documentation/architecture/scs.md), and Web eID native host. See
  [command-line.md](Documentation/architecture/command-line.md) and
  [`refineid(1)`](crates/client/man/refineid.1).
- **`librefineid_pkcs11.so` / `librefineid_pkcs11_local.so`** — PKCS#11
  v2.40 modules for Firefox/NSS, OpenSSL, GnuTLS, OpenSSH (via p11-kit),
  and local-reader-only PAM card login (`pam_pkcs11`).
- **`refineid-gui`** — single-window desktop GUI (GTK 4 or FLTK):
  card status, document signing, card activation, PIN change and PUK
  unblock, and phone pairing. See
  [gui-architecture.md](Documentation/architecture/gui-architecture.md).

## Install

See [INSTALL](INSTALL) for full installation instructions.

- **Ubuntu 26.04 and FreeBSD 15:** signed package repositories, see
  [Documentation/reference/packages.md](Documentation/reference/packages.md).
- **Debian / Ubuntu (`.deb`):**
  ```sh
  script/package-deb.sh
  sudo apt install ./target/deb/refineid_*.deb
  ```
- **NixOS:** see
  [Documentation/reference/install-nixos.md](Documentation/reference/install-nixos.md).
- **FreeBSD / OpenBSD / NetBSD:** see
  [install-freebsd.md](Documentation/reference/install-freebsd.md),
  [install-openbsd.md](Documentation/reference/install-openbsd.md), and
  [install-netbsd.md](Documentation/reference/install-netbsd.md).
- **Generic source build:**
  ```sh
  git clone --recurse-submodules https://github.com/refineid/unix.git
  cd unix
  cargo build --release --workspace
  ```

## Development checks

Enable the repository's mandatory Git hooks once per clone:

```sh
sh tools/install-hooks.sh
```

The pre-commit hook runs fast source, formatting, hygiene, and policy
checks; the pre-push hook runs the complete build, test, Clippy, rustdoc,
`cargo audit`, and `cargo vet` floor.

## Workspace layout

| Directory | Package | Purpose |
| --- | --- | --- |
| [crates/client](crates/client/) | `refineid-client` | Client library and `refineid` CLI (card readout, PIN ops, document signing, EU Trusted Lists, SCS, Web eID). |
| [crates/rapp](crates/rapp/) | `refineid-rapp-core` | Unix RAPP OS adapters (`FilePairingStore`, `SessionLock`, BLE/FreeBSD transport, daemon glue) over `core`'s `refineid-rapp-requester`. |
| [crates/tls](crates/tls/) | `refineid-lib-tls` | Address-pinned, server-authenticated HTTPS client (`rustls` + `aws-lc-rs`). |
| [crates/pkcs11](crates/pkcs11/) | `refineid-unix-pkcs11` | PKCS#11 v2.40 cdylib combining `core`'s local readers with the paired phone slot. |
| [crates/pkcs11-local](crates/pkcs11-local/) | `refineid-unix-pkcs11-local` | Local-reader-only PKCS#11 v2.40 cdylib for PAM card login and screen lockers. |
| [crates/dev-errors](crates/dev-errors/) | `refineid-dev-errors` | Debug-only syslog + GUI Errors sink (compiles to nothing in release builds). |
| [crates/gui-core](crates/gui-core/) | `refineid-gui-core` | Headless GUI controller and presentation driver interface. |
| [crates/gui-gtk4](crates/gui-gtk4/) | `refineid-gui-gtk4` | GTK 4 presentation driver and Web eID prompt. |
| [crates/gui-fltk](crates/gui-fltk/) | `refineid-gui-fltk` | FLTK lightweight presentation driver. |
| [crates/gui](crates/gui/) | `refineid-gui` | Desktop GUI binary (`--driver gtk4\|fltk`, `--web-eid`, `--pair`). |

## Maintainer

Petri Koistinen <petri.koistinen@refineid.fi>. Issues and discussion:
<https://github.com/refineid/unix>.

## License

Apache-2.0. See [LICENSE](LICENSE).

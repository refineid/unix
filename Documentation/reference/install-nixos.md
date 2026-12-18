# Installing RefineID on NixOS

Everything below builds RefineID from this source tree. Nix fetches
every build dependency (Rust toolchain, pcsc-lite, fontconfig, GUI
libraries) by itself; nothing needs to be installed by hand first.
The Rust version and components come from `rust-toolchain.toml`,
packaged by the locked `rust-overlay` input; a daily workflow
refreshes `flake.lock`, so `stable` there is the current stable release.
Both dependency and application builds use this compiler, even when
the system's nixpkgs provides an older Rust. `nix develop` and
`nix-shell` use the same toolchain, including Clippy and rustfmt.

Building needs a few gigabytes of memory free; on a small machine or
VM, add swap before building -- see Troubleshooting. Only the first
build compiles everything: the dependency build is kept in the local
Nix store and reused, so following the repository rebuilds just the
RefineID crates.

## Native SHA-256 Git support (one command)

`refineid/unix` and `refineid/core` are SHA-256 Git repositories. Stock
Nix 2.34 and nixpkgs `fetchgit` / `nix-prefetch-git` only support SHA-1
Git repositories, so evaluating `git+https://github.com/refineid/unix?submodules=1`
or `github:refineid/unix` fails until Nix itself supports SHA-256 object
IDs.

`script/enable-nixos-sha256.sh` enables full native SHA-256 Git support
on NixOS — Nix `2.37.0pre` (from `NixOS/nix#16997`, linked against
`libgit2 2.0 rc`) plus a pure-Nix nixpkgs overlay (`nix/sha256-git-overlay.nix`)
patching `pkgs.fetchgit`, `pkgs.fetchFromGitHub`, and `nix-prefetch-git`
(including submodules and `--leave-dotGit`) — and installs RefineID
directly from `git+https://github.com/refineid/unix?submodules=1`.

On a fresh NixOS machine without this repository checked out:

```sh
curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/refineid/unix/main/script/enable-nixos-sha256.sh -o /tmp/enable-nixos-sha256.sh && sudo sh /tmp/enable-nixos-sha256.sh
```

From a checkout (locally or over SSH):

```sh
script/enable-nixos-sha256.sh [TARGET]
# Pass --sha256-only to enable SHA-256 Nix/fetchgit without installing RefineID.
```

The script installs `/etc/nixos/sha256-git.nix` and
`/etc/nixos/sha256-git-overlay.nix` (also exported by `flake.nix` as
`nixosModules.sha256Git` and `overlays.sha256Git`), imports
`./sha256-git.nix` in `/etc/nixos/configuration.nix` for a Stage 1
rebuild that upgrades `nix` and `nixos-rebuild`, clears any stale SHA-1
`gitv3` cache entries, and then configures and rebuilds RefineID from
`git+https://github.com/refineid/unix?submodules=1` with no local clone.

Tradeoff: the first run compiles pre-release Nix `2.37.0pre` from source
(a few minutes on a multi-core machine; cached in `/nix/store`
thereafter). Remove `./sha256-git.nix` once upstream Nix and nixpkgs
release native SHA-256 Git support. If you prefer to stay on stock
`nix.package`, use the local `path:` clone procedure below instead.

## Automated deployment

For automated installation, updates, and verification (locally or over SSH):

```sh
script/deploy-nixos.sh [TARGET]
# or: make deploy-nixos [TARGET=root@nixos]
```

`TARGET` defaults to `root@nixos` if reachable via SSH, or `local` if running directly on a NixOS host.

If `/etc/nixos/configuration.nix` already imports `git+https://github.com/refineid/unix?submodules=1` (via `script/enable-nixos-sha256.sh`), `deploy-nixos.sh` rebuilds directly from GitHub with `tarball-ttl = 0`. Otherwise (stock SHA-1 Nix), it clones/updates `/etc/nixos/refineid-unix` with its `core/` submodule and uses `path:/etc/nixos/refineid-unix`. It then verifies the CLI, GUI, `pcscd` smart-card service, Firefox enterprise policy, and desktop panels.

## Fresh machine, one command (stock Nix, local clone)

If you prefer not to override `nix.package` with pre-release SHA-256 Nix,
clone the repository with `git` (including the `core/` submodule) and
evaluate the flake via `path:`.

When standing directly at a fresh NixOS machine's root console without this repository checked out:

```sh
nix-shell -p git --run "git clone --recurse-submodules https://github.com/refineid/unix.git /etc/nixos/refineid-unix" && sed -i -e "s|^\(\s*\)\./hardware-configuration\.nix|&\n\1((builtins.getFlake \"path:/etc/nixos/refineid-unix\").nixosModules.default)|" -e "s|^}\$|  programs.git.enable = true;\n  programs.refineid.enable = true;\n  nix.settings = { experimental-features = [ \"nix-command\" \"flakes\" ]; keep-outputs = true; };\n}|" /etc/nixos/configuration.nix && NIX_CONFIG="experimental-features = nix-command flakes" nixos-rebuild switch
```

It expects the generated configuration: an `imports` list with
`./hardware-configuration.nix` and a closing `}` on its own line.
The result is this configuration:

```nix
  imports = [
    ./hardware-configuration.nix
    ((builtins.getFlake "path:/etc/nixos/refineid-unix").nixosModules.default)
  ];
  programs.git.enable = true;
  programs.refineid.enable = true;
  nix.settings = {
    experimental-features = [ "nix-command" "flakes" ];
    # Keep the dependency build in the store across garbage collection,
    # so updates never recompile more than the RefineID crates.
    keep-outputs = true;
  };
```

Flakes are needed while the configuration is evaluated, before the
configuration can enable them, so the first rebuild passes
`NIX_CONFIG` and fetches the clone via `nix-shell -p git`. Every later
rebuild is a plain `sudo nixos-rebuild switch`. Using
`git clone --recurse-submodules` checks out the pinned `core/` Git
submodule alongside this repository.

Browser card login needs `programs.firefox.enable = true;` -- already
present in the generated `configuration.nix` of a graphical install,
so add it only if it is missing.

One rebuild later the system has the `refineid` CLI, the
GUI (in the application menu as "RefineID"), pcscd with the CCID
driver, the PKCS#11 module registered for p11-kit consumers, and
Firefox and Chromium card login. Plug in a reader and run `refineid card`.

## Updating

With native SHA-256 Nix (`script/enable-nixos-sha256.sh`), updating is a
single rebuild directly from GitHub:

```sh
sudo NIX_CONFIG="tarball-ttl = 0" nixos-rebuild switch
```

With stock SHA-1 Nix (`path:/etc/nixos/refineid-unix`), pull the
checkout and its `core/` submodule first:

```sh
sudo git -C /etc/nixos/refineid-unix pull --ff-only
sudo git -C /etc/nixos/refineid-unix submodule update --init --recursive
sudo nixos-rebuild switch
```

For automated deployment and verification (locally or over SSH):

```sh
script/deploy-nixos.sh [TARGET]
```

Only the RefineID crates recompile on an update -- the dependency build
is reused from the local Nix store until `Cargo.lock`, the toolchain, or
the pinned nixpkgs changes, and `nix.settings.keep-outputs = true` keeps
it there across garbage collection.

The sections below unpack the same install for existing
configurations, flake-based systems, and development.

Three paths: the **system-wide install** (recommended -- one option
enables the CLI, the GUI, the smart-card daemon, and Firefox
integration), the **single-user install** (one account gets the
tools), and the **one-off build** (try it without touching the
system configuration).

## 1. System-wide install (recommended)

Works on any NixOS 26.05 or newer with flakes and `git` enabled.
If they are not, add to `/etc/nixos/configuration.nix`:

```nix
programs.git.enable = true;
nix.settings.experimental-features = [ "nix-command" "flakes" ];
```

### 1a. Flake-based system configuration

Clone the repository with its `core/` submodule first (Nix's `git+https://`
and `github:` fetchers do not support SHA-256 Git repositories):

```sh
sudo git clone --recurse-submodules https://github.com/refineid/unix.git /etc/nixos/refineid-unix
```

Add the input and the module to your system flake:

```nix
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";
    refineid = {
      url = "path:/etc/nixos/refineid-unix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { nixpkgs, refineid, ... }: {
    nixosConfigurations.myhost = nixpkgs.lib.nixosSystem {
      modules = [
        ./configuration.nix
        refineid.nixosModules.default
        { programs.refineid.enable = true; }
      ];
    };
  };
}
```

Then rebuild:

```sh
sudo nixos-rebuild switch --flake /etc/nixos#myhost
```

### 1b. Classic (non-flake) system configuration

Clone the repository with its `core/` submodule and reference the
checkout from `/etc/nixos/configuration.nix`:

```sh
git clone --recurse-submodules https://github.com/refineid/unix.git /etc/nixos/refineid-unix
```

```nix
{ config, pkgs, ... }:
{
  imports = [
    ((builtins.getFlake "path:/etc/nixos/refineid-unix").nixosModules.default)
  ];
  programs.refineid.enable = true;
}
```

Then:

```sh
sudo NIX_CONFIG="experimental-features = nix-command flakes" nixos-rebuild switch
```

### What the option does

`programs.refineid.enable = true` gives you:

- `refineid` and `refineid-gui` in the system PATH, plus a
  "RefineID" entry in the application launcher;
- `services.pcscd` running with the CCID reader driver -- no separate
  smart-card setup. Access to `pcscd` through polkit is restricted to
  the active local seat (`subject.local && subject.active`) by default,
  so inactive or SSH sessions on a multi-user machine cannot query the
  reader or exhaust PIN/PUK retry counters on an inserted card. On a
  single-user workstation where you intentionally use `refineid` over
  SSH, opt in explicitly with `programs.refineid.allowRemoteCardAccess = true;`
  (note that any non-root user on the host can then send APDU commands
  to a seated card, including exhausting its PIN/PUK counters);
- the PKCS#11 module registered system-wide for p11-kit consumers
  (OpenSSL via pkcs11-provider, GnuTLS, OpenSSH) through
  `/etc/pkcs11/modules/refineid.module`;
- Firefox card login configured automatically through the
  `SecurityDevices` enterprise policy **when Firefox is enabled with
  `programs.firefox.enable = true`**. Insert the card, open a
  card-login service, pick the certificate, enter PIN 1. If Firefox was
  already running during installation or rebuild, restart Firefox so it
  reads the new enterprise policy. Set
  `programs.refineid.firefoxIntegration = false` to opt out.
- Chromium card login: the autostart entry
  `/etc/xdg/autostart/refineid-browser-token.desktop` registers the
  module in the signed-in user's NSS database (`~/.pki/nssdb`) at each
  desktop login, which Chromium and every other NSS program read.

### Firefox installed some other way

A Firefox that does not come from `programs.firefox.enable` (home
manager without policies, a tarball install) needs one manual,
per-profile registration:

1. Settings > Privacy & Security > Security Devices > Load.
2. Module name: `RefineID`.
3. Module filename: the store path printed by
   `readlink -f $(which refineid) | sed 's,/bin/refineid,/lib/librefineid_pkcs11.so,'`

or from a shell:

```sh
modutil -dbdir sql:$HOME/.mozilla/firefox/<profile> \
        -add RefineID \
        -libfile "$(nix build 'path:/etc/nixos/refineid-unix' --print-out-paths --no-link)/lib/librefineid_pkcs11.so"
```

### Card login

`programs.refineid.cardLogin` logs a user in with the card through
pam_pkcs11 (from the OpenSC project, packaged in this flake) and the
RefineID PKCS#11 module.

Get the fingerprint of the card's authentication certificate with the
card in the reader:

```sh
refineid card
```

and copy the `sha256:` line of the authentication certificate. Then,
in the system configuration:

```nix
  programs.refineid.cardLogin = {
    enable = true;
    users.alice = [
      "sha256: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    ];
  };
```

A fingerprint is accepted as `refineid card` prints it or with colons
between bytes, in either case; a login may list several cards. The
module writes them to `/etc/pam_pkcs11/digest_mapping` as
`AA:BB:...:FF -> alice` lines.

Card login covers:

- console login, and SDDM and GDM's password login, which stack on
  the `login` service;
- `sudo` (and `sudo -i` under sudo-rs);
- the KDE lock screen, when Plasma 6 is enabled. The Plasma 6.6 lock
  screen answers prompts only on its password service `kde`, which
  therefore carries the card rule; its `kde-smartcard` service runs
  beside it but cannot ask for a PIN;
- GDM's smartcard flow (service `gdm-smartcard`), when GDM is enabled.
  GDM offers it on card insertion only when the PKCS#11 module reports
  reader slots before a card is present, which is a separate change
  to the core module.

With a card in the reader the prompt asks for PIN 1, the card signs a
random challenge with its authentication key, and the login succeeds
when the certificate's fingerprint is mapped to the login name. The
PIN is asked before the map is read, so a card mapped to someone else
is asked for its PIN too and then refused. A wrong PIN uses one of the
card's PIN 1 attempts, and the module stops offering PIN entry when few
attempts are left. Without a card, or when card login fails, the
password is asked as before; a forgotten or blocked card never locks the
account out.

No chain, validity period or revocation check is made at login: the map
line is the authorization. Removing a card's line, and rebuilding,
withdraws it.

The PAM rules are set through `security.pam.services.<name>.rules`,
which nixpkgs marks as experimental: its rule order values may change
between releases, so check the generated `/etc/pam.d/login` after a
nixpkgs update. The safety analysis is in
[../security/card-login-stpa.md](../security/card-login-stpa.md).

## 2. Single-user install (manual Firefox setup)

The system-wide install is the recommended path: it wires Firefox
and every p11-kit consumer automatically. When the tools must stay
in one account, only the smart-card daemon is system-wide and the
rest lives in that user's profile. In `/etc/nixos/configuration.nix`:

```nix
  services.pcscd.enable = true;
  nix.settings = {
    experimental-features = [ "nix-command" "flakes" ];
    keep-outputs = true;
  };
```

then, as the user:

```sh
git clone --recurse-submodules https://github.com/refineid/unix.git ~/refineid-unix
nix profile add path:$HOME/refineid-unix
```

That user gets the `refineid` CLI and the GUI, application-menu
entry included; other accounts see nothing. Update with:

```sh
git -C ~/refineid-unix pull --ff-only
git -C ~/refineid-unix submodule update --init --recursive
nix profile upgrade --all
```

Firefox card login needs the manual per-profile registration from
the section above, with the module at
`~/.nix-profile/lib/librefineid_pkcs11.so`.

## 3. One-off build (no system changes)

Clone with submodules first:

```sh
git clone --recurse-submodules https://github.com/refineid/unix.git
cd unix
```

With flakes (`path:.` bypasses Nix's SHA-1-only Git fetcher):

```sh
nix build path:.
./result/bin/refineid card          # full card readout
./result/bin/refineid-gui  # the GUI
```

Without flakes:

```sh
nix-build
./result/bin/refineid card
```

Note: without the system module, pcscd must be running for any card
access -- enable `services.pcscd.enable = true;` in
`configuration.nix` (there is no reliable ad-hoc way to run pcscd on
NixOS).

## 4. Development shell

For hacking on the source:

```sh
nix develop path:. # flakes; or: nix-shell
cargo build --workspace
cargo test --workspace
cargo run -p refineid-client --bin refineid -- card
cargo run -p refineid-gui
```

The shell provides the toolchain, `pcsc_scan` (reader debugging),
`pkcs11-tool` (module debugging), and the NSS tools (`tstclnt`,
`certutil`, `modutil`) for the hardware cert-auth rig, and sets
`LD_LIBRARY_PATH` so a `cargo run` of the GUI finds the graphics
stack.

### Hardware login test (opt-in)

With a card in the reader and a TLS endpoint that requires a client
certificate, the rig in `crates/pkcs11/test/` verifies the
full Firefox login path (NSS -> PKCS#11 module -> card PIN -> TLS
`CertificateVerify`) without a browser:

```sh
nix develop path:. # or: nix-shell
REFINEID_HARDWARE_TEST=1 \
REFINEID_TEST_PIN1=<PIN1> \
HOST=<cert-gated host> REQUEST_PATH=<cert-gated path> \
NSSCKBI="$(nix-build '<nixpkgs>' -A nss --no-out-link)/lib/libnssckbi.so" \
REFINEID_CANONICAL_DYLIB=$PWD/target/release/librefineid_pkcs11.so \
crates/pkcs11/test/headless-cert-auth.sh
```

Build the module first (`cargo build --release -p refineid-unix-pkcs11`),
or point `REFINEID_CANONICAL_DYLIB` at the installed
`/run/current-system/sw/lib/librefineid_pkcs11.so`. A wrong PIN
consumes a card retry, so double-check `REFINEID_TEST_PIN1` before
running; the module refuses further attempts when the counter runs
low.

## 5. Verifying the install

Reader and card visible:

```sh
# pcsc_scan shows your reader, and the card when inserted:
nix shell nixpkgs#pcsc-tools -c pcsc_scan  # or: pcsc_scan
refineid card                              # full readout: identity, certs, PIN counters
```

PKCS#11 module answers:

```sh
# single-user install: ~/.nix-profile/lib/librefineid_pkcs11.so
nix shell nixpkgs#opensc -c pkcs11-tool --module /run/current-system/sw/lib/librefineid_pkcs11.so -L
nix shell nixpkgs#p11-kit -c p11-kit list-modules  # shows refineid when the p11-kit config is active
```

Firefox: with the card inserted, Settings > Privacy & Security >
Security Devices should list `RefineID` with your reader under it,
and a card-login site will prompt for the certificate and PIN 1.

## 6. Host name on the network

NixOS does not enable a multicast DNS responder by default, so
`<host>.local` (matching `networking.hostName`) will not resolve on the
LAN until Avahi is enabled in `/etc/nixos/configuration.nix`:

```nix
  services.avahi = {
    enable = true;
    openFirewall = true;
    publish = {
      enable = true;
      addresses = true;
    };
  };
```

Rebuild with `sudo nixos-rebuild switch`. Once `avahi-daemon` is
running, `<host>.local` resolves dynamically even when DHCP assigns a
new address.

To reach the host by its unqualified name (`ssh <host>`) from a client
that does not search `.local` automatically (such as macOS), let OpenSSH
append the suffix in `~/.ssh/config`:

```
CanonicalizeHostname yes
CanonicalDomains local
CanonicalizeFallbackLocal yes
```

`ssh <host>` then resolves `<host>.local` live without hardcoding an IP
address; the price is one mDNS lookup before any unqualified name that
is not on the local link.

## Troubleshooting

- **RefineID does not appear in the application menu immediately after `nixos-rebuild switch`.**
  The RefineID NixOS module automatically runs desktop database updates and reloads
  running XFCE panels during `nixos-rebuild switch`. If using a non-standard desktop
  environment or window manager that caches menus in RAM, reload the panel or log
  out and back in.
- **Dependency build says a crate requires a newer `rustc`.**
  Update the RefineID source input to include the pinned-toolchain
  configuration. Installing Rust with rustup or in
  `environment.systemPackages` does not change a Nix derivation's
  compiler. For a flake-based system, update its RefineID input and
  rebuild (replace `myhost` with your configuration name):

  ```sh
  cd /etc/nixos
  sudo nix flake update refineid
  sudo nixos-rebuild switch --flake /etc/nixos#myhost
  ```

  For the classic configuration above, use the update command in
  the Updating section. A toolchain change rebuilds dependencies
  once; later source-only updates reuse them. Do not lower crate
  `rust-version` requirements or use `--ignore-rust-version`.

- **Build fails with `rustc was terminated by a deadly signal`.**
  The machine ran out of memory during the final optimisation step,
  which needs several gigabytes on its own. Free up memory (a desktop
  session and parallel compile jobs count against it), give a VM more
  RAM, or add temporary swap and rebuild:

  ```sh
  sudo fallocate -l 8G /var/swapfile
  sudo chmod 600 /var/swapfile
  sudo mkswap /var/swapfile && sudo swapon /var/swapfile
  ```

- **`refineid card` reports no readers.** pcscd is not running
  (`systemctl status pcscd.socket`) or the reader is not attached.
  In a virtual machine, pass the USB reader through to the guest.
- **Firefox shows no certificate prompt.** Check the module is listed
  under Security Devices; a fresh profile enumerates token
  certificates only after the module is registered and the card was
  present when the dialog opened.
- **GUI fails to start with a GL/wayland error.** Run it from the
  installed package (which carries the needed rpath), not by copying
  the bare binary; inside `nix develop`, `LD_LIBRARY_PATH` is already
  set.
- **HTTPS fetches fail with `No CA certificates were loaded from the
  system`.** The client reads the system's roots
  (`/etc/ssl/certs/ca-certificates.crt`, present when `security.pki` is
  at its NixOS defaults); `SSL_CERT_FILE` names another bundle.

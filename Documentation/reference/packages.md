# Packages

The package site is `https://refineid.github.io/unix/`. Each distribution
has its own path and native repository layout. Package managers follow
the signed indexes, so clients can keep the same repository URL across
package versions.

| Path under `/unix/` | Format and targets |
| --- | --- |
| `freebsd/` | FreeBSD pkg, one catalogue per ABI, currently FreeBSD 15 amd64 |
| `ubuntu/` | APT, currently Ubuntu 26.04 LTS (resolute) amd64 and arm64 |
| `debian/` | Reserved for Debian builds with their own suites and dependencies |
| `sunos/` | Reserved for a future SunOS target |

Only add a distribution to the site once its packages and indexes can be
built and verified. Keep the platform outside the file name when its
native packaging convention already identifies the target in the path.

## Install

For an existing installation, keep the trusted key and change just the
repository URL in the source file below. On FreeBSD, run
`pkg update -f -r refineid` and `pkg rquery -r refineid '%n-%v'` to
confirm the new catalogue verifies and lists RefineID before upgrading.
On Ubuntu run `sudo apt update` and `apt policy refineid`. Stop on any
TLS or signature error and check the URL and trusted key.

For a first installation, obtain the expected key fingerprint or digest
from a trusted maintainer channel independent of the download site.

### Ubuntu 26.04

```sh
sudo install -d -m 0755 /etc/apt/keyrings
sudo curl -fsSLo /etc/apt/keyrings/refineid.asc https://refineid.github.io/unix/ubuntu/refineid.asc
gpg --show-keys --with-fingerprint /etc/apt/keyrings/refineid.asc
# Compare this fingerprint with the independently verified fingerprint before continuing.
sudo tee /etc/apt/sources.list.d/refineid.sources >/dev/null <<'EOF'
Types: deb
URIs: https://refineid.github.io/unix/ubuntu
Suites: resolute
Components: main
Signed-By: /etc/apt/keyrings/refineid.asc
EOF
sudo apt update
sudo apt install refineid
```

The same source as one line, in `/etc/apt/sources.list.d/refineid.list`
instead of `refineid.sources`:

```
deb [signed-by=/etc/apt/keyrings/refineid.asc] https://refineid.github.io/unix/ubuntu resolute main
```

`curl` is `sudo apt install curl` where it is missing. `refineid` installs
the CLI, the desktop application and the PKCS#11 module, with pcscd, the
CCID driver and `xdg-desktop-portal-gtk`, which gives the desktop portal
the file chooser the application's file dialogs use.

#### Firefox

The `refineid` package installs the Firefox enterprise policy and places a
copy of `librefineid_pkcs11.so` under `/var/snap/firefox/common/refineid/`
for Ubuntu's Firefox snap (also run `sudo snap connect firefox:pcscd` once
so the snap can reach `pcscd`). If you prefer Mozilla's native `.deb`
Firefox package, install it from Mozilla's APT repository:

```sh
sudo install -d -m 0755 /etc/apt/keyrings
wget -q https://packages.mozilla.org/apt/repo-signing-key.gpg -O- | sudo tee /etc/apt/keyrings/packages.mozilla.org.asc > /dev/null
gpg -n -q --import --import-options import-show /etc/apt/keyrings/packages.mozilla.org.asc | awk '/pub/{getline; gsub(/^ +| +$/,""); if($0 == "35BAA0B33E9EB396F59CA838C0BA5CE6DC6315A3") print "\nThe key fingerprint matches ("$0").\n"; else print "\nVerification failed: the fingerprint ("$0") does not match the expected one.\n"}'
sudo tee /etc/apt/sources.list.d/mozilla.sources > /dev/null << EOF
Types: deb
URIs: https://packages.mozilla.org/apt
Suites: mozilla
Components: main
Signed-By: /etc/apt/keyrings/packages.mozilla.org.asc
EOF
sudo tee /etc/apt/preferences.d/mozilla > /dev/null << EOF
Package: *
Pin: origin packages.mozilla.org
Pin-Priority: 1000
EOF
sudo apt-get update
sudo apt-get install firefox
```

The third command must report that the fingerprint matches. The pin
makes Mozilla's `firefox` deb win over Ubuntu's `firefox` package, which
only installs the snap. Mozilla's page also describes moving the snap
profile (Data migration); after that, `sudo snap remove firefox` removes
the snap. The Firefox policy in the `refineid` package loads the module
into the deb Firefox.

### FreeBSD 15

As root:

```sh
mkdir -p /usr/local/etc/pkg/keys /usr/local/etc/pkg/repos
fetch -o /usr/local/etc/pkg/keys/refineid.pub https://refineid.github.io/unix/freebsd/refineid.pub
sha256 /usr/local/etc/pkg/keys/refineid.pub
# Compare this digest with the independently verified SHA-256 digest before continuing.
cat > /usr/local/etc/pkg/repos/refineid.conf <<'EOF'
refineid: {
  url: "https://refineid.github.io/unix/freebsd/${ABI}",
  signature_type: "pubkey",
  pubkey: "/usr/local/etc/pkg/keys/refineid.pub",
  enabled: yes
}
EOF
pkg update
pkg install refineid
```

The package depends on pcsc-lite, libccid, p11-kit and nss. Installing it
enables pcscd in `/etc/rc.conf` and preserves `pcscd_flags`. Check for a
previous `--disable-polkit` setting and follow the
[FreeBSD authorization guide](install-freebsd.md#2-smart-card-daemon)
before restarting the service. The package adds a devd rule
that enables Bluetooth LE on every USB Bluetooth adapter attach
([install-freebsd.md](install-freebsd.md), "Bluetooth") and enables LE
on adapters already attached. pkg kills any daemon a package script
starts, so the package starts none; its message asks root to run once,
or reboot:

```sh
service pcscd restart
service devd restart
```

Removing the package removes the rule and leaves `/etc/rc.conf` as it
is; `service devd restart` (or a reboot) then drops the rule from devd.

### Known limits

- Ubuntu's Chromium is a snap and cannot load the module
  ([#13](https://github.com/refineid/unix/issues/13)). The
  NSS autostart entry the package installs reaches a Chromium installed
  as a deb.

## Version

The project version is `YY.M.D.B`, in UTC. The date `YY.M.D` is the
workspace version in `Cargo.toml` and says when the code was last touched:
the pre-commit hook (`tools/version-stamp.sh`) moves it to the commit's
day, so it changes at most once a day. The build number `B` is the time
of day of the build as hour * 100 + minute (7 at 00:07, 2105 at 21:05)
and says how fresh the binary is; `crates/client/build.rs`
takes it from `REFINEID_BUILD_NUMBER` when set, else from the clock on
every build, and nothing in the repository records it.
`script/version.sh` prints the project version by the same rule, and
`script/version.sh --day` the date alone. The packaging scripts take one
build number per build: they print the version once and export its `B`
as `REFINEID_BUILD_NUMBER` to the cargo build, so the binaries, the
package version and the package file names carry the same `YY.M.D.B`.
The Nix store path carries the date alone.

Debian and FreeBSD compare each dot-separated run of digits as a number,
so `26.11.7.905` sorts before `26.11.7.1512`, and both after any
`26.11.6.B`.

A development snapshot carries a build mark: with `REFINEID_BUILD_MARK`
set to a word of letters a-z, such as `bob`, the version is
`YY.M.D~<mark>B` (`26.11.7~bob1600`) in the binaries, `script/version.sh`
and the package versions and file names; a release never sets it, and
the `prepare` job fails when it is set. In dpkg a tilde sorts before
anything, even the end of the version, so `26.11.7~bob1600` is below
`26.11.7.1543` and below every release of a later day, while snapshots
of one day order by their minute. FreeBSD's pkg reads the tilde as a
separator and a component that starts with a letter as below every
number, which gives the same order.

## Release

A release is a stamp, made by hand: a tag `vYY.M.D.HHMM`, where `YY.M.D`
is the workspace version in `Cargo.toml` and `HHMM` the UTC time of day
of the stamp, four digits as the clock shows them:

```sh
tag="v$(script/version.sh --day).$(date -u +%H%M)"
git tag "$tag"
git push origin "$tag"
```

The minute tells releases of one day apart, so a day holds at most one
release per minute. The tag's minute is the build number of every binary
and package of the release, without leading zeros: `v26.11.7.0905`
builds version `26.11.7.905`, and `v26.11.7.1512` builds `26.11.7.1512`.
Nothing creates a tag on its own, and a push to `main` never publishes.

After the release `v26.11.7.0905`, `apt policy refineid` shows the
candidate `26.11.7.905` and `pkg rquery '%v' refineid` prints
`26.11.7.905`; the release assets are `refineid_26.11.7.905_all.deb`,
`refineid-cli_26.11.7.905_amd64.deb` and their siblings, and
`refineid-26.11.7.905.pkg`.

## Pipeline

`.github/workflows/packages.yml` runs on a pushed tag and on a manual run.
A tag must be `vYY.M.D.HHMM` with the workspace version as `YY.M.D` and a
valid time of day as `HHMM`; any other tag fails the run before a build.

| Job | Runs on | Does |
| --- | --- | --- |
| `prepare` | Ubuntu runner | checks the tag; takes the build number from the tag's minute, or from the clock on a manual run; reads the pinned `core/` submodule commit |
| `deb` | `ubuntu:26.04` container on an amd64 and an arm64 runner | builds with that build number via `script/package-deb.sh` and records `SHA256SUMS.deb-*` |
| `freebsd` | FreeBSD 15.1 amd64 VM ([vmactions/freebsd-vm](https://github.com/vmactions/freebsd-vm)) | builds with FreeBSD's signed `rust` package via `script/package-freebsd.sh` and records `SHA256SUMS.freebsd-*` |
| `release` | Ubuntu runner, tag only | verifies and combines `SHA256SUMS`, creates the GitHub Release for the tag with every `.deb`, `.pkg`, and `SHA256SUMS`; the notes name the `core` commit |
| `repository` | Ubuntu runner and the FreeBSD VM, environment `packages` | verifies fresh artifacts and release checksums before signing, builds the signed repositories with `script/package-repo.sh`, writes the front page (including key fingerprints/digests) with `script/package-site.sh`, and uploads the site as the Pages artifact |
| `deploy` | Ubuntu runner, environment `github-pages` | deploys the artifact to GitHub Pages on tag pushes (or on a manual run when `republish_pages=true`) |

Run the workflow from `main` with `republish_pages=false` to test the
freshly built signed repositories before the first release. The Pages
artifact remains in Actions. This creates no release or deployment.
With `republish_pages=true`, the workflow rebuilds the published site
from existing releases only. This requires at least one published
release with packages and a checksum manifest.

### Cargo dependency cache

The Ubuntu and FreeBSD build jobs cache dependencies as seven-day GitHub
Actions artifacts per system and architecture. Only successful manual
runs of the packages workflow on the same branch can supply a cache.
The download step verifies the artifact digest. A failed lookup or
download falls back to a clean build and discards any partial files.
Select the `build_only` option on `main` before tagging to warm the release
cache without signing or publishing. Leave `republish_pages` off.
Tags can restore the main cache and never save a release build. A cold
cache still builds all packages.

The artifact name includes the exact Git commit, covering the lockfile,
workspace, Core revision and build scripts. A tag can reuse a dry run of
that same commit. The guest also checks its compiler versions,
workspace path and installed packages before restoring native outputs.
The cache contains registry indexes, downloaded crates and third-party
release dependencies. Each build compiles the Unix and Core path crates
from the checkout. Packaging, checksum verification and signing run
independently of cache hits.

Each build uses the exact `core/` Git submodule commit pinned in the
checked-out tree, and the release notes record it.

Each path below is relative to `https://refineid.github.io/unix/`.
For example, FreeBSD expands `freebsd/${ABI}` to
`freebsd/FreeBSD:15:amd64`. A package is served as
`freebsd/FreeBSD:15:amd64/All/refineid-26.11.7.905.pkg`. Ubuntu serves
the command line package as
`ubuntu/pool/main/r/refineid/refineid-cli_26.11.7.905_amd64.deb`.

```
ubuntu/refineid.asc                    public key (OpenPGP, armored)
ubuntu/dists/resolute/{InRelease,Release,Release.gpg}
ubuntu/dists/resolute/main/binary-{amd64,arm64}/Packages{,.gz,.xz}
ubuntu/pool/main/r/refineid/*.deb
freebsd/refineid.pub                   public key (RSA, PEM)
freebsd/FreeBSD:15:amd64/{meta.conf,packagesite.pkg,data.pkg,...}
freebsd/FreeBSD:15:amd64/All/*.pkg
```

Every package of every release stays in the index. The site is rebuilt
from the GitHub Releases on each tag, so the Releases are the archive and
the site can be regenerated from them at any time. GitHub Pages limits a
published site to 1 GB.

`script/package-repo.sh` checks each repository against the public key
it exports before the job continues: `gpgv` on `InRelease` and
`Release.gpg`, and `pkg update` plus `pkg rquery` from the signed
FreeBSD repository.

FreeBSD's `pkg repo` signs the catalogue with the RSA private key. The
catalogue records package checksums. The client verifies the catalogue
with its pinned public key and checks fetched packages against those
checksums. A standalone release file lacks that catalogue verification.

## Secrets

Both secrets are environment secrets of the `packages` environment, so
only the `repository` job sees them.

| Secret | Content |
| --- | --- |
| `APT_SIGNING_KEY` | armored OpenPGP secret key, Ed25519, no passphrase |
| `PKG_SIGNING_KEY` | PEM RSA 4096 private key |

## One-time setup

For a migration, reuse the existing signing keys. Compare the dry run's
`freebsd/refineid.pub.sha256` with `sha256 -q /usr/local/etc/pkg/keys/refineid.pub`
on a trusted installation and check `ubuntu/refineid.asc.fingerprint`
against the installed APT key. If either differs, resolve the signing key
change before publishing. Steps 1 and 2 are for a new repository.

1. Create the apt signing key on an offline machine:

   ```sh
   export GNUPGHOME="$(mktemp -d)"
   gpg --batch --passphrase '' --quick-gen-key "RefineID packages" ed25519 sign never
   gpg --armor --export-secret-keys "RefineID packages" > apt-signing-key.asc
   gpg --fingerprint "RefineID packages"
   ```

2. Create the pkg signing key:

   ```sh
   openssl genrsa -out pkg-signing-key.pem 4096
   openssl rsa -in pkg-signing-key.pem -pubout | openssl dgst -sha256
   ```

3. Create the `packages` environment (Settings > Environments) with
   deployment branches and tags limited to the tag pattern `v*` and the
   branch `main`, and store the keys in it:

   ```sh
   gh secret set APT_SIGNING_KEY --env packages --repo refineid/unix < apt-signing-key.asc
   gh secret set PKG_SIGNING_KEY --env packages --repo refineid/unix < pkg-signing-key.pem
   ```

   Keep an offline copy of both files, then delete them from the machine.

4. Under Settings > Pages, choose GitHub Actions as the publishing source
   and leave the custom domain empty. Under Settings > Environments >
   `github-pages`, allow deployments from `main` and release tags matching
   `v*`. The deployment artifact contains `index.html`, `freebsd/` and
   `ubuntu/` at its root. GitHub Pages supplies the `/unix/` prefix.

5. Run the workflow manually from `main` with `republish_pages=false`.
   Inspect the generated site and verify both signing keys. Publish the
   fingerprints independently alongside the installation instructions.

6. Push the first release tag as described above. Check
   `https://refineid.github.io/unix/` and test both package managers with
   their existing trusted keys before migrating clients.

## Rotating a key

1. Create the new key as in the one-time setup and replace the secret
   with `gh secret set`.
2. Push a tag, or re-run the `repository` job of the last tag's run: the
   repository is re-signed with the new key, and the new public key replaces
   `ubuntu/refineid.asc` or `freebsd/refineid.pub`.
3. Every user repeats the key download line of the install snippet;
   until then `apt update` and `pkg update` reject the repository.
   Announce the new fingerprint on the beta page.

A key that leaked is rotated the same way, at once.

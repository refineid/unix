# Debian & Ubuntu packaging material

This directory contains the system integration assets packaged into binary
Debian (`.deb`) packages for Debian and Ubuntu systems.

## Packages

Binary `.deb` packages are produced automatically by `script/package-deb.sh`
(or `make package-deb`):

1. **`refineid-pkcs11`** (`Multi-Arch: same`):
   - Multiarch shared library `/usr/lib/${DEB_HOST_MULTIARCH}/librefineid_pkcs11.so`
   - PKCS#11 module symlink `/usr/lib/${DEB_HOST_MULTIARCH}/pkcs11/librefineid_pkcs11.so`
   - Compatibility symlink `/usr/lib/librefineid_pkcs11.so`
   - System p11-kit module `/usr/share/p11-kit/modules/refineid.module`
   - Polkit access rule `/usr/share/polkit-1/rules.d/50-refineid-pcscd.rules`, granting `org.debian.pcsc-lite.access_pcsc` and `access_card` to the active local desktop session (`subject.local && subject.active`) by default; see [Remote card access over SSH](#remote-card-access-over-ssh) below for opting in on a single-user workstation
   - Firefox enterprise policy `/etc/firefox/policies/policies.json`, from `policies.json` here with `@MODULE@` replaced by the multiarch module path
   - Module copy `/var/snap/firefox/common/refineid/librefineid_pkcs11.so` for Ubuntu's Firefox snap, placed by `postinst` (see below)
   - Desktop autostart entry `/etc/xdg/autostart/refineid-browser-token.desktop` running `/usr/libexec/refineid/refineid-browser-token`, which gives the signed-in user's NSS database the module for Chromium
   - Maintainer scripts `postinst`, `postrm` and `prerm` from this directory, managing `ldconfig`, polkit reload, `pcscd.socket` activation and the snap copy.
2. **`refineid-cli`** (`Multi-Arch: foreign`):
   - Command-line tool `/usr/bin/refineid`
   - Manual page `/usr/share/man/man1/refineid.1.gz`
   - zsh completion `/usr/share/zsh/vendor-completions/_refineid`
3. **`refineid-gui`**:
   - Desktop application `/usr/bin/refineid-gui`
   - Freedesktop launcher `/usr/share/applications/refineid.desktop`
   - Scalable icon `/usr/share/icons/hicolor/scalable/apps/refineid.svg`
   - Maintainer scripts triggering `update-desktop-database` and `gtk-update-icon-cache`
4. **`refineid`** (`Architecture: all` metapackage):
   - Metapackage pulling in CLI, PKCS#11, and GUI, with `Recommends: pcscd, libccid, pcsc-tools`.

## Remote card access over SSH

By default, `/usr/share/polkit-1/rules.d/50-refineid-pcscd.rules` limits
silent `pcscd` access to the active local seat (`subject.local && subject.active`).
This prevents other local accounts, service accounts, or remote SSH sessions
on a multi-user host from communicating with a seated card. Even though PINs
cannot be extracted from the card, any account that can reach `pcscd` could
read public holder certificates and send raw APDU `VERIFY` attempts to exhaust
PIN 1, PIN 2, or PUK retry counters and lock the card.

On a **single-user** workstation where you intentionally run `refineid` over
SSH, you can opt in explicitly by installing a higher-priority local override
(for example restricting to your own group or user):

```js
// /etc/polkit-1/rules.d/49-refineid-pcscd-remote.rules
polkit.addRule(function(action, subject) {
    if ((action.id == "org.debian.pcsc-lite.access_pcsc" ||
         action.id == "org.debian.pcsc-lite.access_card") &&
        subject.isInGroup("plugdev")) {
        return polkit.Result.YES;
    }
});
```

Then reload polkit (`sudo systemctl reload polkit`). Do not enable this on
shared multi-user machines where untrusted accounts could reach the reader.

## Firefox from snap

Ubuntu's default Firefox is a snap under strict confinement. Inside it
the host's `/usr/lib` is not at `/usr/lib`, and the dynamic loader is
denied the host filesystem view at `/var/lib/snapd/hostfs`, so neither
the module's host path nor a symlink to it can be loaded; the
`SecurityDevices` entry for the host path does nothing there. The snap
does see `/etc/firefox/policies`, its own common data directory
`/var/snap/firefox/common`, and the `pcscd` socket through its
connected `pcscd` interface.

So `postinst` copies the module to
`/var/snap/firefox/common/refineid/librefineid_pkcs11.so` (directory
0755, file 0644, root-owned) whenever `/var/snap/firefox/common` exists,
on every `configure`, so an upgrade refreshes the copy; `postrm` deletes
the copy on `remove` and `purge`, and the directory when it is empty.
Inside the snap the copy resolves against the snap's own
`libpcsclite.so.1`. `policies.json` names both paths, `FINEID` for the
host path and `FINEID (snap)` for the copy; Firefox silently ignores a
`SecurityDevices` path it cannot load, so a deb-based Firefox sees one
module and the snap sees one module. A Firefox snap installed after the
package gets its copy when the package is next configured
(`apt reinstall refineid-pkcs11`).

The package registers no Thunderbird policy; the same confinement and
the same remedy, a copy under `/var/snap/thunderbird/common`, apply to
Thunderbird's snap if that is ever added.

## Certificate trust

This package installs no national certificate authority files and sets no
`Certificates.Install` policy.

- **Browser client authentication (NSS):** the PKCS#11 module presents an
  in-memory NSS trust record alongside the card's CA certificates only while
  that card is seated (see the
  [module README](../../crates/pkcs11/README.md#nss-trust-records)). On-card
  CA certificates are never persisted to disk.
- **Document signing and verification:** RefineID derives all signer and
  timestamp trust anchors solely from the verified EU Official Journal List
  of Trusted Lists (`trusted-lists/`), never from on-card CA files or
  bundled national `.pem`/`.der` roots.

## Firefox snap and the card daemon

The Firefox snap reaches `pcscd` through its `pcscd` interface, which
is not connected by default on every Ubuntu release. `postinst` connects
it when the snap is installed (`snap connect firefox:pcscd`); without
the connection the module loads inside the snap but sees no reader.

## Debian / Ubuntu Policy Compliance

| Component | Policy Rule | Location in Package |
| --- | --- | --- |
| Shared library | Multiarch (§9.1.1) | `/usr/lib/${DEB_HOST_MULTIARCH}/librefineid_pkcs11.so` |
| PKCS#11 module | Default module path | `/usr/lib/${DEB_HOST_MULTIARCH}/pkcs11/librefineid_pkcs11.so` |
| p11-kit registration | Distro modules in `/usr/share` | `/usr/share/p11-kit/modules/refineid.module` |
| Polkit rule | Distro rules in `/usr/share` | `/usr/share/polkit-1/rules.d/50-refineid-pcscd.rules` |
| Firefox policy | Conffile in `/etc` | `/etc/firefox/policies/policies.json` |
| Firefox snap module copy | Snap common data (`/var/snap/<snap>/common`) | `/var/snap/firefox/common/refineid/librefineid_pkcs11.so` |
| Desktop & icon | Freedesktop / XDG specs | `/usr/share/applications/refineid.desktop`, `/usr/share/icons/...` |
| Package copyright | DEP-5 format (§12.3) | `/usr/share/doc/<pkg>/copyright` |
| Shared library dependencies | Dynamic resolution | Generated via `dpkg-shlibdeps` |

## Building & Installing

Build packages:
```sh
make package-deb
# or: script/package-deb.sh
```

Build and install via package manager:
```sh
make install-deb
# or: script/package-deb.sh --install
```

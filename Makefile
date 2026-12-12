# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0

CARGO ?= cargo

.PHONY: default help build check clean distclean package-deb install-deb deploy-nixos

default: build

help:
	@echo "RefineID for Unix."
	@echo "  make build        -> release build of the whole workspace"
	@echo "  make check        -> full pre-push verification floor"
	@echo "  make package-deb  -> build Debian/Ubuntu (.deb) packages"
	@echo "  make install-deb  -> package and install .deb via native package manager"
	@echo "  make deploy-nixos -> deploy to NixOS target (TARGET=root@nixos)"
	@echo "  make clean        -> remove build artifacts"
	@echo "  make distclean    -> remove build artifacts and distribution archives"
	@echo ""
	@echo "NixOS users: see Documentation/reference/install-nixos.md."

build:
	$(CARGO) build --release --workspace
	@echo ""
	@echo "built:"
	@echo "  target/release/refineid                       (CLI)"
	@echo "  target/release/refineid-gui                   (GUI)"
	@echo "  target/release/librefineid_pkcs11.so          (Firefox/NSS card login)"
	@echo "  target/release/librefineid_pkcs11_local.so    (PAM local-only login)"

package-deb:
	./script/package-deb.sh

install-deb:
	./script/package-deb.sh --install

deploy-nixos:
	./script/deploy-nixos.sh $(TARGET)

check:
	sh ./tools/verify-push.sh

clean:
	-$(CARGO) clean
	rm -rf target result result-*

distclean: clean
	rm -rf refineid-*.tar*

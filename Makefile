CARGO ?= cargo
INSTALL ?= install

DESTDIR ?=
PREFIX ?= /usr
SYSCONFDIR ?= /etc
LOCALSTATEDIR ?= /var
BINDIR ?= $(PREFIX)/bin
DATADIR ?= $(PREFIX)/share

VERSION ?= $(shell sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -n 1)
BIN := target/release/rigprofilectl

.PHONY: all build check test doc fmt clippy install uninstall clean dist

all: build

build:
	$(CARGO) build --workspace --release

fmt:
	$(CARGO) fmt --all -- --check

clippy:
	$(CARGO) clippy --workspace --all-targets -- -D warnings

test:
	$(CARGO) test --workspace

doc:
	RUSTDOCFLAGS="-D warnings" $(CARGO) doc --workspace --no-deps

check: fmt clippy test doc

install:
	@test -x "$(BIN)" || { echo "error: $(BIN) not found; run 'make build' first" >&2; exit 1; }
	$(INSTALL) -D -m 0755 "$(BIN)" "$(DESTDIR)$(BINDIR)/rigprofilectl"
	$(INSTALL) -d -m 0755 "$(DESTDIR)$(DATADIR)/rigprofiled/catalog"
	$(INSTALL) -m 0644 data/catalog/*.toml "$(DESTDIR)$(DATADIR)/rigprofiled/catalog/"
	$(INSTALL) -d -m 0755 "$(DESTDIR)$(DATADIR)/rigprofiled/profiles"
	$(INSTALL) -m 0644 data/profiles/*.toml "$(DESTDIR)$(DATADIR)/rigprofiled/profiles/"
	$(INSTALL) -D -m 0644 data/polkit/io.github.namar66.rigprofiled.policy \
		"$(DESTDIR)$(DATADIR)/polkit-1/actions/io.github.namar66.rigprofiled.policy"
	$(INSTALL) -d -m 0755 "$(DESTDIR)$(SYSCONFDIR)/rigprofiled/profiles"
	$(INSTALL) -d -m 0755 "$(DESTDIR)$(LOCALSTATEDIR)/lib/rigprofiled"

uninstall:
	rm -f "$(DESTDIR)$(BINDIR)/rigprofilectl"
	rm -f "$(DESTDIR)$(DATADIR)/polkit-1/actions/io.github.namar66.rigprofiled.policy"
	rm -rf "$(DESTDIR)$(DATADIR)/rigprofiled"

dist:
	mkdir -p dist
	git archive --format=tar.gz --prefix="rigprofiled-$(VERSION)/" -o "dist/rigprofiled-$(VERSION).tar.gz" HEAD

clean:
	$(CARGO) clean
	rm -rf dist

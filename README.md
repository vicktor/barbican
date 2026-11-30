<p align="center">
  <img src="./barbican.png" alt="Barbican logo" width="240">
</p>

# Barbican

A Rust web server and reverse proxy targeting nginx configuration compatibility on
Debian 13 (x86_64/aarch64), with macOS supported for development.

**Pre-alpha.** Barbican serves static HTML over HTTP/1 on a single loopback
listener. This first phase 2 slice runs on macOS and Linux as an unprivileged user.

## Try it locally

Install the 8-bit PCRE2 development library (10.49 or newer) and pkg-config.
On macOS with Homebrew, use `brew install pcre2 pkgconf`. The
[dependency notes](docs/dependencies.md) include a pinned build for older systems.
From the repository root, validate the example and start the foreground server.

```sh
cargo build --locked --bin barbican
./target/debug/barbican -t -p "$PWD/examples/static" -c nginx.conf
./target/debug/barbican -p "$PWD/examples/static" -c nginx.conf
```

Open [the local site](http://127.0.0.1:18081/) or run
`curl -i http://127.0.0.1:18081/` in a second terminal. The response carries
`Server: Barbican`. Edit [index.html](examples/static/html/index.html) and
refresh to see the change. Press Ctrl-C in the server terminal to stop it.
The [example configuration](examples/static/nginx.conf) also works with nginx.
The gallery serves four NASA Apollo 11 photographs from the local document root.
Open **Pruebas HTTP** and select **Ejecutar pruebas** to inspect live status codes,
media types, received bytes and timings for the page, images, HEAD and a missing file.

To request only the first 32 bytes of the running example, use
`curl -i -H 'Range: bytes=0-31' http://127.0.0.1:18081/`.
The response carries status 206 and a Content-Range header.

## Build and verify

Rust 1.100.1 is pinned for development. MSRV is 1.98 (tested at 1.98.1), stable
minus two minor versions as of 2026-11-30; advances require an explicit review.
See the [official release history](https://blog.rust-lang.org/releases/).

```sh
cargo build --locked
cargo test --locked --workspace
cargo run -p barbican-cli -- -v
# Explicit syntax/loading check; warnings do not imply serving support:
cargo run -p barbican-cli -- -t -p "$PWD/tests/configs" -c nginx-org/nginx.conf -g "barbican_compat lenient;"
cargo install cargo-deny --version 0.22.2 --locked
cargo install cargo-audit --version 0.23.0 --locked
sh scripts/check.sh
```

CI runs formatting, strict Clippy, tests, release builds, MSRV, license/source/
duplicate checks and RustSec auditing. Local commands use the same gates.

The workspace has 15 crates, including `barbican-control` and `barbican-admin`.
ACME and the administration CLI are required for v1.0, scheduled for phases 4–6.
See the [administration contract](docs/administration.md).

## Configuration parsing

The byte-oriented lexer/parser retains original source bytes and locations,
expands literal/glob includes with cycle/resource checks, and offers -t/-T,
-c/-p/-g, -v/-V and -q. Includes are relative to the main configuration directory,
as nginx resolves them. -T preserves raw file contents, including non-UTF-8 bytes.

Strict -t validates the supported static configuration and rejects unimplemented
semantics. Explicit barbican_compat lenient checks syntax and loading with
warnings. Startup always requires a supported configuration. TLS, proxying,
reload and the administration CLI are scheduled for later work.
See [parser scope and limits](docs/configuration.md), [phase 1 status](docs/phase-1-status.md)
and [executed verification](docs/validation.md). No 100% compatibility claim is made.

## Design

- [Roadmap and acceptance gates](docs/roadmap.md)
- [Architecture decisions](docs/adr/README.md)
- [Threat model](docs/security.md)
- [Compatibility matrix](docs/compat-matrix.md)
- [Dependency review](docs/dependencies.md)

Security takes precedence over compatibility and speed. The static implementation
serves files up to 1 MiB with GET and HEAD. It supports single and multipart
byte ranges, ETag and Last-Modified validation, and If-Range using nginx's
default static-file policy. Virtual hosts share the listener and can select a
different document root, index and default MIME type by Host and location.
See the [routing example](docs/configuration.md#static-routing) and the rules
for [loading nginx MIME tables](docs/configuration.md#mime-tables).

Licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
Package names are local only (`publish = false`); crates.io publication is undecided.
On 2026-11-30, the crates.io API reported `barbican` already registered (0.2.4)
and `barbican-server` not found. No name has been reserved or published; the
published name needs owner approval before release.

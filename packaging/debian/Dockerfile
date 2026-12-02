FROM rust:1.100.1-slim-trixie@sha256:67cf051fdb723de30d10e8814b77dcbf8b4cb4ed9db58c2b7f9ffe2c3a4c1322
RUN apt-get update && apt-get install -y --no-install-recommends build-essential ca-certificates curl file pkg-config dpkg-dev python3 && rm -rf /var/lib/apt/lists/*
COPY scripts/build-routing-pcre2.sh /opt/
RUN sh /opt/build-routing-pcre2.sh /opt/pcre2
ENV PKG_CONFIG_PATH=/opt/pcre2/lib/pkgconfig RUSTUP_TOOLCHAIN=1.100.1
RUN cargo install --locked --version 3.8.0 cargo-deb && cargo install --locked --version 0.5.10 cargo-cyclonedx
WORKDIR /src
COPY Cargo.toml Cargo.lock LICENSE-MIT LICENSE-APACHE ./
COPY crates crates
COPY packaging packaging
COPY tests/support tests/support
RUN cargo fetch --locked
ENV CARGO_NET_OFFLINE=true
ENTRYPOINT ["sh","packaging/debian/build.sh","/out"]

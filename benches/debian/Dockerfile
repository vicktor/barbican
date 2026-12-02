FROM rust:1.100.1-slim-trixie@sha256:67cf051fdb723de30d10e8814b77dcbf8b4cb4ed9db58c2b7f9ffe2c3a4c1322 AS reference
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential ca-certificates curl libpcre2-dev libssl-dev perl pkg-config \
    procps python3 wrk zlib1g-dev && rm -rf /var/lib/apt/lists/*
COPY scripts/build-routing-pcre2.sh scripts/build-nginx-reference.sh /opt/
RUN sh /opt/build-routing-pcre2.sh /opt/pcre2 && sh /opt/build-nginx-reference.sh /opt/reference
ENV PKG_CONFIG_PATH=/opt/pcre2/lib/pkgconfig
WORKDIR /src

FROM reference
COPY Cargo.toml Cargo.lock ./
COPY crates crates
COPY tests/support tests/support
COPY packaging/debian/link-release.sh /opt/
RUN sh /opt/link-release.sh
COPY examples/static examples/static
COPY tests/compat tests/compat
COPY benches benches
ARG SOURCE_REVISION
ENV BARBICAN_BENCH_REVISION=${SOURCE_REVISION}
USER 65534:65534
ENTRYPOINT ["python3", "-B", "benches/debian/measure.py"]

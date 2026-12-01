#!/bin/sh
# Build a pinned, nginx compatibility reference. Requires C build tools and
# PCRE2/OpenSSL/zlib development headers. Never installs or starts a service.
set -eu
reference_root=${1:?usage: build-nginx-reference.sh /absolute/temp/directory}
case "$reference_root" in /*) ;; *) echo 'an absolute output directory is required' >&2; exit 1 ;; esac
mkdir -p "$reference_root"
curl --fail --location --proto '=https' --tlsv1.2 \
  https://nginx.org/download/nginx-1.28.0.tar.gz -o "$reference_root/nginx.tar.gz"
printf '%s  %s\n' c6b5c6b086c0df9d3ca3ff5e084c1d0ef909e6038279c71c1c3e985f576ff76a "$reference_root/nginx.tar.gz" | sha256sum --check
tar -xzf "$reference_root/nginx.tar.gz" -C "$reference_root"
cd "$reference_root/nginx-1.28.0"
./configure --prefix="$reference_root/runtime" --with-stream --with-http_gzip_static_module \
  --with-http_realip_module --with-http_ssl_module --with-http_v2_module --with-stream_ssl_module \
  --with-stream_ssl_preread_module
make -j2

#!/usr/bin/env bash
# Run the kernel, PHP-FPM and HTTP proxy differentials on ABI 9 even on older hosted runners.
set -euo pipefail
nginx=$1
php_fpm=$2
test_binary=$(cargo test --locked -p barbican-http --lib --no-run --message-format=json |
    jq -r 'select(.target.name? == "barbican_http" and .executable != null) | .executable' | tail -1)
test -x "$test_binary"
guest_args=("$test_binary" --ignored sandbox::linux::tests::)
php_args=(python3 tests/compat/php_fpm.py --sandbox-unix --barbican "$PWD/target/debug/barbican"
          --nginx "$nginx" --php-fpm "$php_fpm")
proxy_args=(python3 tests/compat/proxy_unix_sandbox.py --sandbox --barbican "$PWD/target/debug/barbican" --nginx "$nginx")
app_args=(python3 tests/compat/application_gateways.py --sandbox-unix --barbican "$PWD/target/debug/barbican" --nginx "$nginx" --uwsgi /usr/bin/uwsgi --uwsgi-plugin)
# The x86-64 runner's landlock_create_ruleset(NULL, 0, VERSION) returns its supported ABI.
if python3 -c 'import ctypes, sys; sys.exit(ctypes.CDLL(None).syscall(444, None, 0, 1) < 9)'; then
    "${guest_args[@]}"
    "${php_args[@]}"
    "${proxy_args[@]}"
    exec "${app_args[@]}"
fi

sudo apt-get install -y --no-install-recommends virtme-ng qemu-system-x86 busybox-static
kernel_dir=$(mktemp -d "$RUNNER_TEMP/unix-pool-kernel.XXXXXXXX")
release=7.1.1-070101-generic
suffix=${release}_7.1.1-070101.202606191302_amd64.deb
(
    cd "$kernel_dir"
    for package in "linux-image-unsigned-$suffix" "linux-modules-$suffix"; do
        curl --fail --silent --show-error --location --retry 3 --remote-name "https://kernel.ubuntu.com/mainline/v7.1.1/amd64/$package"
    done
    cat <<SUMS | sha256sum --check
814db54fc099eeecc821289ff0351567644125d05adf95790071b00f249e4951  linux-image-unsigned-$suffix
b9327f6f5a563613586dc771aef60bef14b22a0bf8d861c99b07ed6ef92a027b  linux-modules-$suffix
SUMS
    for package in ./*.deb; do dpkg-deb -x "$package" .; done
    # Ubuntu mainline packages use a merged /usr. Reproduce the distro layout for depmod and virtme.
    if [[ -d usr/lib/modules && ! -e lib ]]; then ln -s usr/lib lib; fi
    depmod -b "$kernel_dir" "$release"
)
printf -v kernel_command '%q ' "${guest_args[@]}"
printf -v php_command '%q ' "${php_args[@]}"
printf -v proxy_command '%q ' "${proxy_args[@]}"
printf -v app_command '%q ' "${app_args[@]}"
timeout --kill-after=10s 6m vng -r "$kernel_dir/boot/vmlinuz-$release" --cpus 2 --memory 2G --user "$(id -un)" -e "set -e; uname -r; $kernel_command && $php_command && $proxy_command && $app_command"

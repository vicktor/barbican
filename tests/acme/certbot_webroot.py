"""Issue, renew and revoke a real Certbot lineage against Pebble through Barbican HTTP."""
import argparse
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time


def ports(count):
    with ExitStack() as stack:
        reserved = [stack.enter_context(socket.socket()) for _ in range(count)]
        for sock in reserved:
            sock.bind(("127.0.0.1", 0))
        return [sock.getsockname()[1] for sock in reserved]


@contextmanager
def process(args, port, log, env=None):
    with log.open("w+b") as output, subprocess.Popen(args, stdout=output, stderr=output, env=env) as daemon:
        try:
            end = time.monotonic() + 8
            while time.monotonic() < end:
                if daemon.poll() is not None:
                    raise RuntimeError(f"{Path(args[0]).name} exited with {daemon.returncode}")
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=.2):
                        break
                except ConnectionRefusedError:
                    time.sleep(.025)
            else:
                raise TimeoutError(Path(args[0]).name)
            yield
        finally:
            if daemon.poll() is None:
                daemon.terminate()
                try:
                    daemon.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    daemon.kill()


@contextmanager
def authority(base, pebble, chall, http_port, tls_port, *, dns_management=None, eab_keys=None, authz_reuse=0):
    ca_port, management, dns, allocated_management = ports(4)
    if dns_management is None:
        dns_management = allocated_management
    cert, key = base / "pebble.pem", base / "pebble.key"
    trust, signer, request = (base / n for n in ("root.pem", "root.key", "pebble.csr"))
    extensions = base / "server.ext"
    extensions.write_text("subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n"
                          "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                          "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n")
    ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"]
    for command in (["req", "-x509", *ec, "-days", "1", "-subj", "/CN=Pebble test root",
                     "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                     "-addext", "subjectKeyIdentifier=hash", "-keyout", signer, "-out", trust],
                    ["req", "-new", *ec, "-subj", "/CN=localhost", "-keyout", key, "-out", request],
                    ["x509", "-req", "-in", request, "-CA", trust, "-CAkey", signer, "-set_serial", "1",
                     "-days", "1", "-extfile", extensions, "-out", cert]):
        subprocess.run(["openssl", *command], capture_output=True, check=True)
    addr = lambda port: f"127.0.0.1:{port}"
    config = base / "pebble.json"
    config.write_text(json.dumps({"pebble": {
        "listenAddress": addr(ca_port), "managementListenAddress": addr(management),
        "externalAccountBindingRequired": bool(eab_keys), "externalAccountMACKeys": eab_keys or {},
        "certificate": str(cert), "privateKey": str(key), "httpPort": http_port, "tlsPort": tls_port,
        "retryAfter": {"authz": 1, "order": 1}}}))
    with ExitStack() as stack:
        stack.enter_context(process([chall, "-http01", "", "-https01", "", "-doh", "", "-tlsalpn01", "",
                                     "-dnsserver", addr(dns), "-management", addr(dns_management),
                                     "-defaultIPv4", "127.0.0.1", "-defaultIPv6", ""],
                                    dns_management, base / "dns.log"))
        env = dict(os.environ, PEBBLE_VA_NOSLEEP="1", PEBBLE_VA_ALWAYS_VALID="0",
                   PEBBLE_AUTHZREUSE=str(authz_reuse), PEBBLE_WFE_NONCEREJECT="0")
        stack.enter_context(process([pebble, "-config", config, "-dnsserver", addr(dns)],
                                    ca_port, base / "ca.log", env))
        yield f"https://{addr(ca_port)}/dir", trust


def exercise(args):
    with tempfile.TemporaryDirectory(prefix="barbican-acme-") as tmp, ExitStack() as stack:
        base = Path(tmp)
        port, tls_port = ports(2)
        root = base / "html"
        root.mkdir()
        (base / "logs").mkdir()
        domain = "barbican.example.test"
        config = base / "nginx.conf"
        config.write_text(f"events {{}} http {{ server {{ listen 127.0.0.1:{port}; server_name {domain}; root html; }} }}")
        original_config = config.read_bytes()
        stack.enter_context(process([args.barbican, "-p", str(base) + "/", "-c", config],
                                    port, base / "daemon.log"))
        directory, trust = stack.enter_context(authority(base, args.pebble, args.challtestsrv, port, tls_port))
        env = dict(os.environ, REQUESTS_CA_BUNDLE=str(trust), NO_PROXY="127.0.0.1,localhost",
                   no_proxy="127.0.0.1,localhost")
        common = [args.certbot, "--non-interactive", "--server", directory, "--config-dir", base / "certbot",
                  "--work-dir", base / "work", "--logs-dir", base / "certbot-logs"]
        plugin = ["--webroot", "-w", root]
        method = "webroot"
        if args.nginx_plugin:
            ctl = base / "barbican-nginx"
            shutil.copy2(Path(__file__).resolve().parents[2] / "packaging/certbot/barbican-nginx", ctl)
            (base / "barbican").symlink_to(args.barbican.resolve())
            plugin = ["--nginx"]
            method = "nginx"
            common.extend(["--nginx-ctl", ctl, "--nginx-server-root", base,
                           "--http-01-port", str(port), "--nginx-sleep-seconds", "1"])
        live = base / "certbot/live" / domain

        def certbot(*command):
            result = subprocess.run([*common, *command], capture_output=True, timeout=90, env=env)
            if result.returncode:
                diagnostic = (base / "certbot-logs/letsencrypt.log").read_text()
                for line in diagnostic.splitlines():
                    if "barbican:" in line or "reload failed" in line:
                        print(line[:512])
                raise AssertionError((command[0], result.stderr.decode(errors="replace")[-1200:]))

        certbot("certonly", *plugin, "--agree-tos", "--register-unsafely-without-email", "-d", domain)
        original = (live / "cert.pem").read_bytes()
        first = (live / "cert.pem").resolve(strict=True)
        renewal = (base / "certbot/renewal" / (domain + ".conf")).read_text()
        assert f"authenticator = {method}" in renewal and domain in renewal and directory in renewal
        certbot("renew", "--force-renewal", "--no-random-sleep-on-renew", "--cert-name", domain)
        assert (live / "cert.pem").resolve(strict=True) != first and original == first.read_bytes()
        assert (live / "cert.pem").read_bytes() != original and (live / "privkey.pem").is_symlink()
        certbot("revoke", "--cert-path", live / "cert.pem", "--reason", "superseded", "--no-delete-after-revoke")
        log = (base / "logs/access.log").read_text()
        paths = {line.split('"')[1].split()[1] for line in log.splitlines()
                 if '"GET /.well-known/acme-challenge/' in line and '" 200 ' in line}
        assert paths, "expected an HTTP-01 request for initial issuance"
        assert config.read_bytes() == original_config
        print(f"Certbot {method} issued, renewed and revoked against Pebble, served {len(paths)} distinct challenge(s) and restored the configuration.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for command in ("barbican", "pebble", "challtestsrv", "certbot"):
        parser.add_argument("--" + command, required=True, type=Path)
    parser.add_argument("--nginx-plugin", action="store_true")
    exercise(parser.parse_args())

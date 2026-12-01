"""Install with Certbot's nginx installer and check the renewed certificate over TLS."""
import argparse
from contextlib import ExitStack
from http.client import HTTPConnection
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import tempfile

from certbot_webroot import authority, ports, process

PACKAGING = Path(__file__).resolve().parents[2] / "packaging/certbot"


def fetch_leaf(port, host):
    # Pebble issues from an ephemeral root. Pin the exact installed leaf in the caller.
    with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
        with ssl._create_unverified_context().wrap_socket(raw, server_hostname=host) as conn:
            cert = conn.getpeercert(binary_form=True)
            conn.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
            body = bytearray()
            while chunk := conn.recv(4096):
                body.extend(chunk)
            assert b" 200 OK" in body and body.endswith(b"site with TLS")
            return cert


def exercise(args):
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="bc-inst-") as tmp, ExitStack() as stack:
        base = Path(tmp)
        port, https_port = ports(2)
        host = "installer.example.test"
        root = base / "html"
        root.mkdir()
        (root / "index.html").write_bytes(b"site with TLS")
        (base / "logs").mkdir()
        settings = base / "certbot"
        settings.mkdir(mode=0o700)
        template = settings / "options-ssl-nginx.conf"
        shutil.copyfile(PACKAGING / template.name, template)
        ctl = base / "barbican-nginx"
        shutil.copy2(PACKAGING / ctl.name, ctl)
        (base / "barbican").symlink_to(args.barbican.resolve())
        conf = base / "nginx.conf"
        conf.write_text(f"""events {{}}
http {{
    server {{
        listen 127.0.0.1:{port};
        server_name {host};
        root {root};
    }}
    server {{
        listen 127.0.0.1:{port};
        server_name neighbour.example.test;
        return 200 neighbour;
    }}
}}
""")
        common = ["-p", str(base) + "/", "-c", conf]
        stack.enter_context(process([args.barbican, *common], port, base / "daemon.log"))
        directory, trust = stack.enter_context(authority(base, args.pebble, args.challtestsrv, port, https_port))
        env = dict(os.environ, REQUESTS_CA_BUNDLE=str(trust), NO_PROXY="127.0.0.1,localhost",
                   no_proxy="127.0.0.1,localhost")
        def certbot(*action):
            result = subprocess.run([args.certbot, *action, "--non-interactive", "--server", directory,
                                     "--config-dir", settings, "--work-dir", base / "work",
                                     "--logs-dir", base / "certbot-logs", "--nginx-ctl", ctl,
                                     "--nginx-server-root", base, "--nginx-sleep-seconds", "1",
                                     "--http-01-port", str(port), "--https-port", str(https_port)],
                                    capture_output=True, timeout=90, env=env)
            if result.returncode:
                raise RuntimeError(result.stderr.decode(errors="replace")[-2000:])

        def check_installed():
            for binary in (args.barbican, args.nginx):
                subprocess.run([binary, *common, "-t"], check=True, capture_output=True)
            assert template.read_bytes() == (PACKAGING / template.name).read_bytes()
            conn = HTTPConnection("127.0.0.1", port, timeout=4)
            try:
                conn.request("GET", "/", headers={"Host": "neighbour.example.test"})
                reply = conn.getresponse()
                assert reply.status == 200 and reply.read() == b"neighbour"
            finally:
                conn.close()
            peer = fetch_leaf(https_port, host)
            installed = ssl.PEM_cert_to_DER_cert((settings / "live" / host / "cert.pem").read_text())
            assert peer == installed
            return peer

        certbot("run", "--nginx", "--no-redirect", "--agree-tos", "--register-unsafely-without-email", "-d", host)
        original = check_installed()
        certbot("renew", "--force-renewal", "--no-random-sleep-on-renew", "--cert-name", host)
        assert check_installed() != original
        # The strict policy must still reject unsupported DHE suites in this same deployment.
        saved = template.read_bytes()
        template.write_bytes(saved.replace(b"ssl_ciphers ", b"ssl_ciphers DHE-RSA-AES128-GCM-SHA256:"))
        assert subprocess.run([args.barbican, *common, "-t"], capture_output=True).returncode != 0
        template.write_bytes(saved)
        check_installed()
    print("Certbot nginx installed and renewed a served TLS leaf. Both configuration tests and the neighbouring site passed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for tool in ("barbican", "nginx", "pebble", "challtestsrv", "certbot"):
        parser.add_argument("--" + tool, required=True, type=Path)
    exercise(parser.parse_args())

"""Compare managed TLS versions on a dedicated listener and preserve shared-site policy."""
import argparse
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "acme"))
from certbot_webroot import ports, process
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "compat"))
from tls_clients import client
from tls_ocsp import fixtures


def run(args):
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="bc-sec-tls-") as tmp:
        base = Path(tmp)
        http, tls = ports(2)
        for folder in ("logs", "html", "sites-enabled", "sites-available"):
            (base / folder).mkdir(mode=0o755)
        (base / "html/index.html").write_bytes(b"healthy")
        cert, key = base / "site.pem", base / "site.key"
        subprocess.run(["openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1",
                        "-subj", "/CN=app.test", "-addext", "subjectAltName=DNS:app.test",
                        "-keyout", key, "-out", cert], capture_output=True, check=True)
        main = base / "main.conf"
        common = ["-p", str(base) + "/", "-c", main]
        main.write_text("events {} http { root html; include sites-enabled/*.conf; }")
        site = base / "sites-available/app.test.conf"
        app = f"""server {{ listen 127.0.0.1:{tls} ssl; server_name app.test;
            ssl_certificate {cert}; ssl_certificate_key {key}; }}
"""
        plain = f"server {{ listen 127.0.0.1:{http}; server_name app.test; return 308 https://app.test:{tls}$request_uri; }}\n"
        original = ("# operator comment\n# barbican:begin site v1\n" + plain + app + "# barbican:end site\n").encode()
        site.write_bytes(original)
        (base / "sites-enabled" / site.name).symlink_to("../sites-available/app.test.conf")
        env = dict(os.environ, BARBICAN_STATE_DIR=str(base/"state"), BARBICAN_CONTROL_SOCKET=str(base/"ctl"))
        def secure(*flags, ok=True):
            result = subprocess.run([args.barbican, "secure", "app.test", *flags, *common, "--json"],
                                    env=env, capture_output=True, timeout=10)
            assert (result.returncode == 0) == ok, (flags, result.stderr)
            return json.loads(result.stdout) if ok else result.stderr

        def check(allow12):
            for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
                ctx = ssl.create_default_context(cafile=str(cert))
                ctx.minimum_version = ctx.maximum_version = version
                with socket.create_connection(("127.0.0.1", tls), timeout=3) as raw:
                    try:
                        conn = ctx.wrap_socket(raw, server_hostname="app.test")
                    except ssl.SSLError as error:
                        assert version == ssl.TLSVersion.TLSv1_2 and not allow12 and "PROTOCOL_VERSION" in str(error), error
                        continue
                    with conn:
                        assert version == ssl.TLSVersion.TLSv1_3 or allow12
                        conn.sendall(b"GET / HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n")
                        with conn.makefile("rb") as stream:
                            assert stream.read().endswith(b"healthy")

        ca, reader = client(base, "client-authority")
        _, stranger = client(base, "other")
        def verify_client(reference):
            for identity in (None, reader, stranger):
                ctx = ssl.create_default_context(cafile=str(cert))
                ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
                if identity:
                    ctx.load_cert_chain(*identity)
                try:
                    with socket.create_connection(("127.0.0.1",tls),timeout=4) as raw:
                        with ctx.wrap_socket(raw,server_hostname="app.test") as conn:
                            conn.sendall(b"GET / HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n")
                            resp = conn.makefile("rb").read()
                    status = int(resp.split(b" ",2)[1])
                except ssl.SSLError:
                    status = "TLS alert"
                assert status == (200 if identity != stranger else 400 if reference else "TLS alert"), status

        policies = {}
        flag = ["--only", "tls"]
        with process([args.barbican, *common], http, base/"daemon.log", env):
            for profile in ("intermediate", "modern", "strict"):
                select = [*flag, "--profile", profile]
                secure(*select, "--dry-run")
                secure(*select, "--yes")
                policies[profile] = site.read_bytes()
                assert secure(*select, "--yes")["action"] == "unchanged"
                check(profile == "intermediate")
            neighbor = base / "sites-enabled/neighbor.conf"
            neighbor.write_text(app.replace("app.test;", "neighbor.test;"))
            assert b"shared TLS listener" in secure("--undo", "tls", "--dry-run", ok=False)
            assert site.read_bytes() == policies["strict"]
            neighbor.unlink()
            assert secure("--undo", "tls", "--yes")["action"] == "undone"
            assert site.read_bytes() == original
            neighbor.write_text(app.replace("app.test;", "neighbor.test;"))
            assert b"shared" in secure(*flag, "--profile", "modern", "--dry-run", ok=False)
            assert site.read_bytes() == original
            neighbor.unlink()
            secure(*flag, "--profile", "modern", "--client-ca", ca, "--dry-run", ok=False)
            select = [*flag, "--profile", "strict", "--client-ca", ca]
            secure(*select, "--yes")
            mtls = site.read_bytes()
            verify_client(False)
            assert secure(*select, "--yes")["action"] == "unchanged"
            assert secure(*flag, "--yes")["action"] == "unchanged"
            secure(*flag, "--profile", "intermediate", "--dry-run", ok=False)
            secure("--undo", "tls", "--yes")
            assert site.read_bytes() == original
            secure(*flag, "--yes")
            secure("--undo", "--yes")
            assert site.read_bytes() == original
            batch = ["--only", "tls,headers,hsts"]
            first = secure(*batch, "--yes")
            assert first["action"] == "secured" and first["id"]
            active = site.read_bytes()
            assert b"max-age=300" in active
            assert secure(*batch, "--yes")["action"] == "unchanged" and site.read_bytes() == active
            secure("--undo", "--yes")
            assert site.read_bytes() == original
            neighbor.write_text(app.replace("app.test;", "neighbor.test;"))
            secure("--only", "headers,tls", "--profile", "modern", "--yes", ok=False)
            assert site.read_bytes() == original
            neighbor.unlink()
        for profile, data in policies.items():
            site.write_bytes(data)
            subprocess.run([args.nginx, *common, "-t"], check=True, capture_output=True)
            with process([args.nginx, *common, "-g", "daemon off;"], http, base/"nginx.log"):
                check(profile == "intermediate")
        site.write_bytes(mtls)
        with process([args.nginx, *common, "-g", "daemon off;"], http, base/"nginx-mtls.log"):
            verify_client(True)
        proofs = base / "ocsp"
        proofs.mkdir()
        issuer, leaf, proof_key, staple, _, invalid, _ = fixtures(proofs, 1, "app.test")
        site.write_bytes(original)
        def verify_staple():
            observed = subprocess.run(["openssl", "s_client", "-connect", f"127.0.0.1:{tls}", "-servername", "app.test",
                                       "-verify_hostname", "app.test", "-CAfile", issuer, "-verify_return_error", "-status", "-tls1_3"],
                                      input=b"", check=True, capture_output=True, timeout=4)
            assert b"Cert Status: good" in observed.stdout and b"Serial Number: 19" in observed.stdout
        secure(*flag, "--staple-file", staple, "--dry-run", ok=False)
        trust = original.replace(f"ssl_certificate {cert};".encode(),
                                 f'ssl_certificate "{leaf}"; ssl_trusted_certificate "{issuer}";'.encode())
        trust = trust.replace(f"ssl_certificate_key {key}".encode(), f'ssl_certificate_key "{proof_key}"'.encode())
        site.write_bytes(trust)
        with process([args.barbican, *common], http, base/"ocsp.log", env):
            select = [*flag, "--profile", "modern", "--staple-file", staple]
            secure(*select, "--yes")
            staged = site.read_bytes()
            verify_staple()
            assert secure(*flag, "--yes")["action"] == "unchanged"
            secure(*flag, "--staple-file", invalid[0], "--yes", ok=False)
            assert site.read_bytes() == staged
            verify_staple()
            secure("--undo", "tls", "--yes")
            assert site.read_bytes() == trust
        site.write_bytes(staged)
        with process([args.nginx, *common, "-g", "daemon off;"], http, base/"nginx-ocsp.log"):
            verify_staple()
        print("Three managed TLS policies matched nginx handshakes; shared socket refusal and byte-exact undo passed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for tool in ("barbican", "nginx"):
        parser.add_argument("--" + tool, required=True, type=Path)
    run(parser.parse_args())

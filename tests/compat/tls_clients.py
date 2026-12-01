"""Compare client authentication, virtual host isolation and trust bundles."""
import argparse
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile

from tls_http import keypair, running


def client(base, name):
    def openssl(*command):
        subprocess.run(["openssl", *command], capture_output=True, check=True)
    ca, key = base / (name + "-ca.pem"), base / (name + "-ca.key")
    ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "1"]
    openssl("req", "-x509", *ec, "-subj", "/CN=" + name, "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", key, "-out", ca)
    cert, private, csr = (base / (name + ext) for ext in (".pem", ".key", ".csr"))
    openssl("req", "-new", *ec, "-subj", "/CN=reader", "-keyout", private, "-out", csr)
    ext = base / "client.ext"
    ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n")
    openssl("x509", "-req", "-in", csr, "-CA", ca, "-CAkey", key, "-set_serial", "1", "-days", "1",
            "-extfile", ext, "-out", cert)
    return ca, (cert, private)


def exercise(args):
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        (base / "html").mkdir()
        (base / "logs").mkdir()
        cert, key = keypair(base, "server")
        primary, reader = client(base, "primary")
        extra, alternate = client(base, "extra")
        _, stranger = client(base, "stranger")
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        conf = base / "site.conf"
        tls = f"listen 127.0.0.1:{port} ssl; root html; ssl_certificate {cert}; ssl_certificate_key {key};"
        conf.write_text(f"""events {{}} http {{ ssl_client_certificate {primary}; ssl_trusted_certificate {extra};
            ssl_verify_client on;
            server {{ {tls} server_name public.test; ssl_verify_client off; return 200 public; }}
            server {{ {tls} server_name required.test; return 200 required; }}
            server {{ {tls} server_name optional.test; ssl_verify_client optional; return 200 optional; }}
        }}""")
        for binary in (args.nginx, args.barbican):
            nginx = binary == args.nginx
            common = [binary, "-p", str(base) + "/", "-c", conf]
            subprocess.run([*common, "-t"], check=True, capture_output=True)
            with running(common + (["-g", "daemon off;"] if nginx else []), port):
                for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
                    def request(sni, host, identity=None):
                        ctx = ssl.create_default_context(cafile=str(cert))
                        ctx.check_hostname = False
                        ctx.minimum_version = ctx.maximum_version = version
                        if identity:
                            ctx.load_cert_chain(*identity)
                        try:
                            with socket.create_connection(("127.0.0.1", port), timeout=3) as raw:
                                with ctx.wrap_socket(raw, server_hostname=sni) as conn:
                                    conn.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
                                    data = bytearray()
                                    while chunk := conn.recv(4096):
                                        data.extend(chunk)
                                    return int(data.split(b" ", 2)[1])
                        except ssl.SSLError:
                            return "TLS alert"
                    for name, identity, status in [
                        ("public", None, 200), ("required", None, 400), ("optional", None, 200),
                        ("required", reader, 200), ("required", alternate, 200), ("optional", reader, 200),
                        ("required", stranger, 400 if nginx else "TLS alert"),
                    ]:
                        actual = request(name + ".test", name + ".test", identity)
                        assert actual == status, (binary, version, name, actual, status)
                    assert request("public.test", "required.test") == 421
                    assert request("optional.test", "required.test", reader) == 421
            print(f"{binary.name} passed client authentication with two trusted issuers and SNI/Host isolation.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", required=True, type=Path)
    parser.add_argument("--barbican", required=True, type=Path)
    exercise(parser.parse_args())

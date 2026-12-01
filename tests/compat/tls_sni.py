"""Observe certificate and content selection independently on one TLS socket."""
import argparse
from http.client import HTTPResponse
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile

from tls_http import keypair, running


def exercise(binary, name):
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        (base / "logs").mkdir()
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        config, certificates = [], {}
        for label, names, flags in (("named", "named.test *.named.test", ""),
                                    ("default", "default.test", "default_server")):
            root = base / label
            root.mkdir()
            (root / "index.html").write_text(label)
            cert, key = keypair(base, label)
            certificates[label] = ssl.PEM_cert_to_DER_cert(cert.read_text())
            config.append(f"server {{ listen 127.0.0.1:{port} ssl {flags}; server_name {names}; "
                          f"root {root}; ssl_certificate {cert}; ssl_certificate_key {key}; }}")
        (base / "site.conf").write_text("events {} http { " + " ".join(config) + " }")
        args = [str(binary), "-p", str(base) + "/", "-c", "site.conf"]
        subprocess.run([*args, "-t"], check=True, capture_output=True, timeout=5)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        for label in certificates:
            context.load_verify_locations(cafile=str(base / (label + ".pem")))
        with running(args + (["-g", "daemon off;"] if name == "nginx" else []), port):
            for sni, identity in ((None, "default"), ("unknown.test", "default"),
                                  ("NAMED.test", "named"), ("sub.named.test", "named")):
                for host in (None, "named.test", "default.test", "unknown.test"):
                    with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
                        with context.wrap_socket(raw, server_hostname=sni) as client:
                            assert client.getpeercert(binary_form=True) == certificates[identity], (name, sni)
                            request = "GET / HTTP/1.0\r\n" + (f"Host: {host}\r\n" if host else "") + "\r\n"
                            client.sendall(request.encode())
                            with HTTPResponse(client) as res:
                                res.begin()
                                body = res.read().decode()
                                expected = {"named.test": "named", "default.test": "default"}.get(host, "default")
                                assert (res.status, body) == (200, expected), (name, sni, host, body, expected)
        print(f"{name}: verified 16 SNI and Host combinations against certificate DER and response bytes.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", required=True, type=Path)
    parser.add_argument("--barbican", type=Path)
    options = parser.parse_args()
    exercise(options.nginx.resolve(), "nginx")
    if options.barbican:
        exercise(options.barbican.resolve(), "barbican")

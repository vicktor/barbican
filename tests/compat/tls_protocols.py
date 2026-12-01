"""Measure protocol negotiation with http inheritance and SSL virtual server overrides."""
import argparse
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile

from tls_http import keypair, running


def exercise(binary, name):
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        (base / "html").mkdir()
        (base / "logs").mkdir()
        cert, key = keypair(base, "protocols")
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        args = [str(binary), "-p", str(base) + "/", "-c", "site.conf"]
        config = base / "site.conf"
        def write(http, default, named):
            def site(host, flags, protocols):
                policy = f"ssl_protocols {protocols};" if protocols else ""
                return (f"server {{ listen 127.0.0.1:{port} ssl {flags}; server_name {host}; root html; "
                        f"{policy} ssl_certificate {cert}; ssl_certificate_key {key}; }}")
            config.write_text("events {} http { " + (f"ssl_protocols {http}; " if http else "") +
                              site("named.test", "", named) + site("default.test", "default_server", default) + " }")
        for http, default, named, allowed in [
                ("TLSv1.3", "", "", ("TLSv1.3",)),
                ("TLSv1.2", "", "TLSv1.3", ("TLSv1.2",)),
                ("TLSv1.3", "TLSv1.2 TLSv1.3", "TLSv1.2", ("TLSv1.2", "TLSv1.3"))]:
            write(http, default, named)
            subprocess.run([*args, "-t"], check=True, capture_output=True, timeout=5)
            with running(args + (["-g", "daemon off;"] if name == "nginx" else []), port):
                for sni in ("named.test", "default.test", None):
                    for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
                        context = ssl.create_default_context(cafile=str(cert))
                        context.check_hostname = False
                        context.minimum_version = context.maximum_version = version
                        with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
                            try:
                                with context.wrap_socket(raw, server_hostname=sni) as client:
                                    result = client.version()
                            except ssl.SSLError as error:
                                assert error.reason in ("TLSV1_ALERT_PROTOCOL_VERSION", "UNSUPPORTED_PROTOCOL"), error
                                result = None
                        attempted = version.name.replace("_", ".")
                        assert result == (attempted if attempted in allowed else None), (name, http, default, sni, attempted, result)
        write("TLSv7.0", "", "")
        assert subprocess.run([*args, "-t"], capture_output=True, timeout=5).returncode != 0
        if name == "barbican":
            for obsolete in ("SSLv3", "TLSv1", "TLSv1.1"):
                write(obsolete, "", "")
                failure = subprocess.run([*args, "-t"], capture_output=True, timeout=5)
                assert failure.returncode and b"TLSv1.2 or TLSv1.3" in failure.stderr
        print(f"{name}: verified 18 protocol negotiations and rejection of an unknown protocol.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", required=True, type=Path)
    parser.add_argument("--barbican", type=Path)
    args = parser.parse_args()
    exercise(args.nginx.resolve(), "nginx")
    if args.barbican:
        exercise(args.barbican.resolve(), "barbican")

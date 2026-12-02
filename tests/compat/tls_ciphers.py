"""Measure TLS 1.2 suite selection, per-SNI overrides and TLS 1.3 independence."""
import argparse
import json
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile

from tls_http import keypair, running

def exercise(binary, name, algorithm):
    aes128 = f"ECDHE-{algorithm}-AES128-GCM-SHA256"
    aes256 = f"ECDHE-{algorithm}-AES256-GCM-SHA384"
    chacha = f"ECDHE-{algorithm}-CHACHA20-POLY1305"
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        (base / "html").mkdir()
        (base / "logs").mkdir()
        cert, key = keypair(base, "ciphers", rsa=algorithm == "RSA")
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        args = [str(binary), "-p", str(base) + "/", "-c", "site.conf"]
        config = base / "site.conf"
        common = f"listen 127.0.0.1:{port} ssl; root html; ssl_certificate {cert}; ssl_certificate_key {key}; "
        dh = Path(__file__).resolve().parents[1] / "configs/certbot/ssl-dhparams.pem"
        config.write_text(f"events {{}} http {{ ssl_dhparam {dh}; ssl_ciphers {aes256}:{aes128}; ssl_prefer_server_ciphers on; "
                          f"server {{ {common} server_name default.test; }} "
                          f"server {{ {common} server_name client.test; ssl_dhparam {dh}; ssl_prefer_server_ciphers off; }} "
                          f"server {{ {common} server_name chacha.test; ssl_ciphers {chacha}; }} }}")
        check = subprocess.run([*args, "-t"], check=True, capture_output=True, timeout=5)
        if name == "barbican":
            assert check.stderr.count(b"finite-field DH parameter file") == 2
            for host in ("default.test", "client.test", "chacha.test"):
                audited = subprocess.run([binary, "audit", host, "-p", base, "-c", config, "--json"],
                                         check=True,capture_output=True,timeout=5)
                site, = json.loads(audited.stdout)["sites"]
                suites = site["configured_suites"][f"127.0.0.1:{port}"]
                v12 = [v["cipher"] for v in suites if v["version"] == "TLSv1.2"]
                want = ["CHACHA20_POLY1305_SHA256"] if host == "chacha.test" else ["AES_256_GCM_SHA384","AES_128_GCM_SHA256"]
                assert v12 == [f"TLS_ECDHE_{algorithm}_WITH_{v}" for v in want], suites
                assert len([v for v in suites if v["version"] == "TLSv1.3"]) == 3
                assert "tls_ciphers" not in {f["rule"] for f in site["findings"]}
        with running(args + (["-g", "daemon off;"] if name == "nginx" else []), port):
            for host, expected in (("default.test", aes256), ("client.test", aes128), ("chacha.test", chacha)):
                for offer, version, want in ((f"{aes128}:{aes256}:{chacha}", ssl.TLSVersion.TLSv1_2, expected),
                                              (chacha, ssl.TLSVersion.TLSv1_2, chacha if expected == chacha else None),
                                              (aes128, ssl.TLSVersion.TLSv1_3, "TLSv1.3")):
                    ctx = ssl.create_default_context(cafile=str(cert))
                    ctx.check_hostname = False
                    ctx.minimum_version = ctx.maximum_version = version
                    ctx.set_ciphers(offer)
                    with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
                        try:
                            with ctx.wrap_socket(raw, server_hostname=host) as stream:
                                actual = stream.version() if version == ssl.TLSVersion.TLSv1_3 else stream.cipher()[0]
                        except ssl.SSLError as error:
                            assert error.reason in ("SSLV3_ALERT_HANDSHAKE_FAILURE", "TLS_ALERT_HANDSHAKE_FAILURE"), error
                            actual = None
                    assert actual == want, (name, host, offer, version, actual, want)
        configured = config.read_text()
        for declaration in ("ssl_dhparam;", f"ssl_dhparam {dh} {dh};",
                            f"ssl_dhparam {dh}; ssl_dhparam {dh};", f"location / {{ ssl_dhparam {dh}; }}"):
            config.write_text(configured.replace(f"server_name client.test; ssl_dhparam {dh};",
                                                 f"server_name client.test; {declaration}"))
            rejected = subprocess.run([*args, "-t"], capture_output=True, timeout=5)
            assert rejected.returncode and b"ssl_dhparam" in rejected.stderr, rejected.stderr
        config.write_text(configured.replace(str(dh), str(base / "absent-dh.pem")))
        missing = subprocess.run([*args, "-t"], capture_output=True, timeout=5)
        assert (missing.returncode == 0) == (name == "barbican"), missing.stderr
        if name == "barbican":
            for unsupported in ("HIGH", "AES128-SHA", "UNKNOWN", f"{aes128}:RC4"):
                config.write_text(configured.replace(f"{aes256}:{aes128}", unsupported))
                error = subprocess.run([*args, "-t"], capture_output=True, timeout=5)
                assert error.returncode and b"colon-separated" in error.stderr
        print(f"{name} {algorithm}: verified nine suite negotiations including client/server order, SNI, refusal and TLS 1.3.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", required=True, type=Path)
    parser.add_argument("--barbican", type=Path)
    args = parser.parse_args()
    for algorithm in ("ECDSA", "RSA"):
        exercise(args.nginx.resolve(), "nginx", algorithm)
        if args.barbican:
            exercise(args.barbican.resolve(), "barbican", algorithm)

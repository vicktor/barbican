"""Compare the CLI's read-only configured certificate inventory with OpenSSL."""
import argparse
import hashlib
import json
from pathlib import Path
import ssl
import subprocess
import tempfile

from native_lifecycle import openssl


def exercise(binary):
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        ca, signer, req, private, leaf, chain = (base / n for n in
            ("ca.pem", "ca.key", "leaf.csr", "leaf.key", "leaf.pem", "chain.pem"))
        ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "45"]
        openssl("req", "-x509", *ec, "-subj", "/CN=Test CA", "-keyout", signer, "-out", ca)
        openssl("req", "-new", *ec, "-subj", "/CN=inventory.example.test", "-keyout", private, "-out", req)
        ext = base / "extensions"
        ext.write_text("subjectAltName=DNS:inventory.example.test,DNS:*.alias.test,IP:127.0.0.1\n"
                       "authorityInfoAccess=OCSP;URI:http://status.example.test/check\n")
        openssl("x509", "-req", "-in", req, "-CA", ca, "-CAkey", signer, "-set_serial", "23456",
                "-days", "45", "-extfile", ext, "-out", leaf)
        chain.write_bytes(leaf.read_bytes() + ca.read_bytes())
        private.unlink()  # Inspection must never open the private key.
        config = base / "site.conf"
        server = (f"server {{ listen 127.0.0.1:18443 ssl; ssl_certificate {chain}; "
                  f"ssl_certificate_key {private}; server_name ")
        config.write_text("events {} http { root .; " + server + "one.test; }" + server + "two.test; } }")

        def cli(*command, success=True):
            result = subprocess.run([binary, "cert", *command, "-c", config, "-p", base],
                                    capture_output=True, timeout=5)
            assert (result.returncode == 0) == success, result.stderr
            if not success:
                assert not result.stdout
            return result.stdout

        all_chains = json.loads(cli("list", "--json"))
        assert len(all_chains) == 1 and len(all_chains[0]["chain"]) == 2
        for name in ("inventory.example.test", "ALPHA.alias.test", "127.0.0.1"):
            assert json.loads(cli("show", name, "--json")) == all_chains
        cli("show", "x.y.alias.test", "--json", success=False)
        assert b"SHA-256" in cli("show", "alpha.alias.test")
        for entry, cert in zip(all_chains[0]["chain"], (leaf, ca)):
            assert entry["sha256"] == hashlib.sha256(openssl("x509", "-in", cert, "-outform", "DER")).hexdigest()
            expiry = openssl("x509", "-in", cert, "-noout", "-enddate").decode().split("=")[1].strip()
            assert entry["not_after"] == ssl.cert_time_to_seconds(expiry)
        first = all_chains[0]["chain"][0]
        assert first["ocsp_responders"] == ["http://status.example.test/check"]
        assert all_chains[0]["expiry_renewal_threshold"] == first["not_after"] - 30 * 86400
        assert {"DNSName(inventory.example.test)", "DNSName(*.alias.test)"} <= set(first["sans"])
        chain.write_text("not a PEM file")
        cli("list", "--json", success=False)
        config.write_text("events {} http { root .; server { listen 127.0.0.1:18080; } }")
        assert json.loads(cli("list", "--json")) == []
        print("Configured chains, wildcards, key-free reads, fingerprints, validity and OCSP addresses matched.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--barbican", required=True, type=Path)
    exercise(parser.parse_args().barbican)

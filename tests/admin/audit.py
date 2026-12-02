"""Check local audit attribution, inheritance, scoring and the CI exit status."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile

from secure_hsts import issue_local_certificate


def run(binary):
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        (base / "html").mkdir()
        config = base / "nginx.conf"
        tls_site = base / "tls.conf"
        tls_site.write_text("""server { listen 127.0.0.1:19002 ssl;
            server_name safe.test alias.test;
            ssl_certificate test.pem; ssl_certificate_key test.key;
            if ($uri ~ (?:^/\\.|~$|\\.(?:sql|bak)$)) { return 404; }
            add_header Strict-Transport-Security max-age=300 always;
            add_header X-Content-Type-Options nosniff always;
            add_header X-Frame-Options SAMEORIGIN always;
            add_header Referrer-Policy strict-origin always;
            add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;
            add_header Content-Security-Policy-Report-Only "base-uri 'self'; object-src 'none'" always;
            location /backend { proxy_pass http://local; }
        }""".replace("test.pem", str(base / "test.pem")).replace("test.key", str(base / "test.key")))
        config.write_text("""events {} http {
            root html;
            upstream local { server 127.0.0.1:8000; server 192.0.2.1:80 down; }
            include tls.conf;
            server { listen 127.0.0.1:19001; server_name plain.test;
                location /backend { proxy_pass http://192.0.2.2:80; } }
        }""")
        tls_site.chmod(0o644)
        config.chmod(0o644)
        subprocess.run(["openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "31",
                        "-subj", "/CN=safe.test", "-addext", "subjectAltName=DNS:safe.test,DNS:alias.test",
                        "-keyout", base / "test.key", "-out", base / "test.pem"], check=True, capture_output=True)
        def audit(*args, expected=0):
            p = subprocess.run([binary, "audit", *args, "-p", base, "-c", config, "--json"],
                               capture_output=True, timeout=5)
            assert p.returncode == expected, (args, p.stderr)
            if args != ("unknown.test",):
                assert p.stdout, p.stderr
            return json.loads(p.stdout)["sites"] if p.stdout else None

        both = audit("--all", "--fail-on", "high", expected=1)
        assert [r["site"] for r in both] == ["plain.test", "safe.test"]
        assert {f["rule"] for f in both[0]["findings"]} == {"https", "upstream_http", "private_path_guards"}
        assert both[1]["score"] == 100
        assert audit("alias.test")[0]["site"] == "alias.test"
        assert audit("unknown.test", expected=1) is None
        original = tls_site.read_text()
        tls_site.write_text(original.replace("location /backend", "location = /login"))
        assert [f["rule"] for f in audit("safe.test")[0]["findings"]] == ["login_rate"]
        tls_site.write_text(original)
        (base / "html/metrics").write_text("harmless fixture")
        assert [f["rule"] for f in audit("safe.test")[0]["findings"]] == ["telemetry_access"]
        (base / "html/metrics").unlink()
        tls_site.write_text(original.replace("location /backend", "location /metrics"))
        assert [f["rule"] for f in audit("safe.test")[0]["findings"]] == ["telemetry_access"]
        tls_site.write_text(original.replace("safe.test alias.test", "wrong.test"))
        assert [f["rule"] for f in audit("wrong.test")[0]["findings"]] == ["certificate_name"]
        tls_site.write_text(original)
        (base / "test.key").chmod(0o644)
        tls_site.chmod(0o664)
        assert {f["rule"] for f in audit("safe.test")[0]["findings"]} == {"key_permissions", "site_config_permissions"}
        (base / "test.key").chmod(0o600)
        tls_site.chmod(0o644)
        tls_site.write_text(original.replace("proxy_pass", "add_header X-Frame-Options DENY; proxy_pass"))
        row = audit("safe.test", "--fail-on", "medium", "--min-severity", "high", expected=1)[0]
        assert row["findings"] == [] and row["score"] < 100
        row = audit("safe.test")[0]
        assert {f["rule"] for f in row["findings"]} == {"hsts", "nosniff", "framing", "referrer", "browser_permissions", "content_security_policy"}
        for good, bad, rule in [
            ("SAMEORIGIN", "ALLOW", "framing"),
            ("strict-origin always", "unsafe-url always", "referrer"),
            ("camera=()", "camera=(*)", "browser_permissions"),
            ("object-src 'none'", "object-src *; object-src 'none'", "content_security_policy"),
        ]:
            tls_site.write_text(original.replace(good,bad))
            assert [f["rule"] for f in audit("safe.test")[0]["findings"]] == [rule]
        for age in ("0", "300;max-age=300", "-5", "300;includeSubDomains=bad"):
            tls_site.write_text(original.replace("max-age=300", f'"max-age={age}"'))
            row = audit("safe.test")[0]
            assert [f["rule"] for f in row["findings"]] == ["hsts"], row
        tls_site.write_text(original)
        stored = base / "test.pem"
        first, second = base / "first", base / "second"
        first.mkdir()
        second.mkdir()
        ca, leaf, _ = issue_local_certificate(first, "safe.test")
        wrong_ca, _, _ = issue_local_certificate(second, "safe.test")
        for supplied, expected in [(ca, True), (wrong_ca, False)]:
            stored.write_bytes(leaf.read_bytes()+supplied.read_bytes())
            row = audit("safe.test")[0]
            assert "certificate_issuer_links" in row["rules"]
            assert ("certificate_issuer_links" not in {f["rule"] for f in row["findings"]}) == expected
        snapshot = {p.name: p.read_bytes() for p in base.iterdir() if p.is_file()}
        audit()
        assert {p.name: p.read_bytes() for p in base.iterdir() if p.is_file()} == snapshot
        print("Local audit verified virtual hosts, aliases, named upstreams, header inheritance and independent severity thresholds.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--barbican", required=True, type=Path)
    run(parser.parse_args().barbican.resolve())

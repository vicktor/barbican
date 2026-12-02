"""Compare staged HSTS and independent header undo on the same local nginx site."""

import argparse
from http.client import HTTPResponse
import json
import os
import re
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "acme"))
from certbot_webroot import ports, process


def hostname(value):
    alias = "www." + value
    if len(alias) > 253 or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                                    for label in alias.split(".")):
        raise argparse.ArgumentTypeError("use a lowercase DNS hostname with room for a www alias")
    return value


def issue_local_certificate(base, domain):
    ca, ca_key = base / "ca.pem", base / "ca.key"
    cert, key, csr = base / "site.pem", base / "site.key", base / "site.csr"
    extensions = base / "server.ext"
    extensions.write_text(f"subjectAltName=DNS:{domain},DNS:www.{domain}\n"
                          "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
                          "extendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n")
    for args in (
        ["req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1", "-subj", "/CN=Barbican local test CA",
         "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
         "-addext", "subjectKeyIdentifier=hash", "-keyout", ca_key, "-out", ca],
        ["req", "-new", "-nodes", "-newkey", "rsa:2048", "-subj", "/CN=Barbican test endpoint",
         "-keyout", key, "-out", csr],
        ["x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key, "-set_serial", "1", "-days", "1",
         "-extfile", extensions, "-out", cert],
    ):
        subprocess.run(["openssl", *args], check=True, capture_output=True, timeout=15)
    return ca, cert, key


def verify_resolved(domain, port, ca, transport):
    result = subprocess.run(
        ["curl", "-q", "--silent", "--show-error", "--noproxy", "*", "--proto", "=https",
         "--resolve", f"{domain}:{port}:127.0.0.1", "--cacert", ca, "--max-time", "5",
         "--http1.1", "--head", "--output", "-",
         "--write-out", "%{remote_ip} %{response_code} %{ssl_verify_result}", f"https://{domain}:{port}/"],
        capture_output=True, text=True, timeout=8,
    )
    assert result.returncode == 0, result.stderr
    lines = result.stdout.splitlines()
    assert lines[-1] == "127.0.0.1 200 0", lines
    fields = [line.partition(":")[2].strip() for line in lines if line.lower().startswith("strict-transport-security:")]
    assert fields == [transport], (domain, fields)


def run(args):
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        base = Path(tmp).resolve()
        for folder in ("logs", "sites-enabled", "sites-available", "public"):
            (base / folder).mkdir()
        http, tls = ports(2)
        domain = args.domain
        ca, cert, key = issue_local_certificate(base, domain)
        key.chmod(0o640)
        def external_key():
            st = key.stat()
            return st.st_ino, st.st_uid, st.st_gid, st.st_mode, key.read_bytes()

        external = external_key()
        trust = ssl.create_default_context(cafile=str(ca))
        conf = base / "main.conf"
        conf.write_text(f"""events {{}} pid logs/daemon.pid; error_log stderr; http {{
            access_log off; root "{base}/public";
            add_header Content-Security-Policy-Report-Only first always;
            add_header Content-Security-Policy-Report-Only second;
            include sites-enabled/*.conf;
        }}""")
        site = base / f"sites-available/{domain}.conf"
        names = f"server_name {domain} www.{domain};"
        plain = f"server {{ listen 127.0.0.1:{http}; {names} return 308 https://{domain}:{tls}$request_uri; }}"
        app = f"""server {{ listen 127.0.0.1:{tls} ssl; {names}
            ssl_certificate "{cert}"; ssl_certificate_key "{key}";
            location / {{ return 200 original; }}
            location /missing {{ return 404; }}
            location /own {{ add_header X-Frame-Options DENY always; return 404; }}
        }}"""
        before = f"# barbican:begin site v1\n{plain}\n{app}\n# barbican:end site\n".encode()
        site.write_bytes(before)
        (base / "sites-enabled" / site.name).symlink_to(f"../sites-available/{site.name}")
        config = ["-p", str(base) + "/", "-c", conf]
        state = base / "state"
        env = dict(os.environ, BARBICAN_STATE_DIR=str(state), BARBICAN_CONTROL_SOCKET=str(base / "ctl"))
        snapshots = []

        def secure(*flags, ok=True):
            result = subprocess.run(
                [args.barbican, "secure", domain, *flags, *config, "--json"],
                env=env, capture_output=True, timeout=10,
            )
            assert (result.returncode == 0) == ok, (flags, result.stderr)
            if ok:
                return json.loads(result.stdout)

        def verify(browser, transport):
            for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
                trust.minimum_version = trust.maximum_version = version
                verify_responses(browser, transport)

        def verify_responses(browser, transport):
            for host, path, status, encrypted in (
                (domain, "/", 308, False), (domain, "/", 200, True),
                (f"www.{domain}", "/missing", 404, True), (domain, "/own", 404, True),
            ):
                with socket.create_connection(("127.0.0.1", tls if encrypted else http), timeout=5) as raw:
                    with (trust.wrap_socket(raw, server_hostname=host) if encrypted else raw) as conn:
                        conn.sendall(f"HEAD {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
                        with HTTPResponse(conn, method="HEAD") as reply:
                            reply.begin()
                            assert reply.status == status
                            if not encrypted:
                                assert reply.headers["Location"] == f"https://{host}:{tls}{path}"
                            get = lambda name: reply.headers.get_all(name, [])
                            assert get("Strict-Transport-Security") == ([transport] if transport and encrypted else [])
                            assert get("X-Content-Type-Options") == (["nosniff"] if encrypted and browser else [])
                            if path == "/own":
                                assert get("X-Frame-Options") == ["DENY"]
                            else:
                                expected = ["first"] if status == 404 else ["first", "second"]
                                assert get("Content-Security-Policy-Report-Only") == expected

        def live_audit(browser, transport, version_visible=False):
            cmd = [args.barbican, "audit", "--external", f"https://{domain}:{tls}", "--resolve", "127.0.0.1", "--json"]
            result = subprocess.run([*cmd, "--ca-bundle", ca], check=True, capture_output=True, timeout=10)
            evidence = json.loads(result.stdout)
            assert all(v["verified"] and v["peer"] == f"127.0.0.1:{tls}" and v["status"] == 200
                       for v in evidence["versions"])
            findings = {f["rule"] for f in evidence["observation"]["findings"]}
            assert ("server_version" in findings) == version_visible
            assert ("root_hsts" in findings) == (not transport)
            assert ("root_nosniff" in findings) == (not browser)
            assert all((rule not in findings) == browser for rule in ("referrer", "framing", "browser_permissions")), findings
            assert "content_security_policy" in findings  # The operator supplied two unrelated report-only fields.
            if browser and transport == "max-age=31536000":
                for negative in (cmd, [arg.replace(f"https://{domain}:", "https://wrong.test:") if isinstance(arg,str) else arg
                                       for arg in [*cmd, "--ca-bundle", ca]]):
                    bad = subprocess.run(negative, capture_output=True, timeout=10)
                    assert bad.returncode and not any(v["verified"] for v in json.loads(bad.stdout)["versions"])

        def snapshot(browser, transport):
            verify(browser, transport)
            snapshots.append((site.read_bytes(), browser, transport))
            live_audit(browser, transport)
            if transport:
                verify_resolved(domain, tls, ca, transport)

        hsts = ["--only", "hsts"]
        headers = ["--only", "headers"]
        trial = "max-age=300"
        for invalid in (
            before.replace(f"listen 127.0.0.1:{tls} ssl;".encode(), f"listen 127.0.0.1:{tls};".encode()),
            before.replace(b"location / {", b"add_header Strict-Transport-Security operator always; location / {"),
            before.replace(b"location / {", b"\n# barbican:begin secure header-inheritance v2\nlocation / {"),
        ):
            site.write_bytes(invalid)
            secure(*hsts, "--dry-run", ok=False)
            assert site.read_bytes() == invalid
        site.write_bytes(before)
        secure(*hsts, "--hsts-stage", "week", "--dry-run", ok=False)
        secure(*hsts, "--hsts-preload", "--dry-run", ok=False)
        assert trial in secure(*hsts, "--dry-run")["diff"]
        assert not state.exists()
        with process([args.barbican, *config], http, base / "server.log", env):
            assert secure("--only", "fs", "--yes")["action"] == "unchanged"
            assert external_key() == external
            changed = secure(*hsts, "--yes")
            assert json.loads((state / "history" / changed["id"] / "manifest.json").read_text())["version"] == 1
            snapshot(False, trial)
            secure(*headers, "--yes")
            snapshot(True, trial)
            secure(*hsts, "--hsts-stage", "year", "--dry-run", ok=False)
            for stage, seconds in (("week", 604800), ("month", 2592000), ("year", 31536000)):
                secure(*hsts, "--hsts-stage", stage, "--yes")
                assert secure(*hsts, "--yes")["action"] == "unchanged"
                snapshot(True, f"max-age={seconds}")
            secure(*hsts, "--hsts-preload", ok=False)
            secure(*hsts, "--hsts-preload", "--yes")
            preload = "max-age=31536000; includeSubDomains; preload"
            snapshot(True, preload)
            protected = site.read_bytes()
            secure("--undo", "headers", "--yes")
            snapshot(False, preload)
            secure("--undo", "hsts", "--yes")
            assert site.read_bytes() == before
            secure(*headers, "--yes")
            headers_only = site.read_bytes()
            # Simulate the prior v1 format, where the browser block owned inherited copies.
            begin = b"\n# barbican:begin secure header-inheritance v1\n"
            end = b"# barbican:end secure header-inheritance\n"
            left, copies = headers_only.split(begin)
            content, right = copies.split(end, 1)
            prefix = b"\n# barbican:begin secure headers v1\n"
            assert right.startswith(prefix)
            site.write_bytes(left + prefix + content + right[len(prefix):])
            secure(*hsts, "--yes")
            snapshot(True, trial)
            assert site.read_bytes().count(begin) == protected.count(begin) == 1
            edit = b"# keep this comment in the surviving browser measure\n"
            site.write_bytes(site.read_bytes().replace(prefix, prefix + edit))
            secure("--undo", "hsts", "--yes")
            assert site.read_bytes() == headers_only.replace(prefix, prefix + edit)
            snapshot(True, None)
            secure("--undo", "headers", "--yes")
            assert site.read_bytes() == before
            snapshot(False, None)
            for measure in ("headers", "hsts", "hide", "redirect"):
                secure("--only", measure, "--yes")
            secure("--only", "methods", "--allow-methods", "GET,HEAD", "--yes")
            edit = b"# operator edit made after activation\n"
            active = edit + site.read_bytes()
            site.write_bytes(active)
            protected_history = set((state / "history").iterdir())
            unknown = b"# barbican:begin secure future v1\n# barbican:end secure future\n"
            invalid = active.replace(b"# barbican:end site", unknown + b"# barbican:end site")
            site.write_bytes(invalid)
            secure("--undo", "--yes", ok=False)
            assert site.read_bytes() == invalid and set((state / "history").iterdir()) == protected_history
            site.write_bytes(active)
            secure("--undo", ok=False)
            assert secure("--undo", "--dry-run")["action"] == "would_undo"
            assert site.read_bytes() == active and set((state / "history").iterdir()) == protected_history
            result = secure("--undo", "--yes")
            assert set((state / "history").iterdir()) - protected_history == {state / "history" / result["id"]}
            assert site.read_bytes() == edit + before
            assert secure("--undo", "--yes")["action"] == "unchanged"
            verify(False, None)
            subprocess.run([args.barbican, "rollback", result["id"], *config], env=env, check=True, capture_output=True)
            assert site.read_bytes() == active
        for data, browser, transport in snapshots:
            site.write_bytes(data)
            with process([args.nginx, *config, "-g", "daemon off;"], http, base / "nginx.log"):
                verify(browser, transport)
                live_audit(browser, transport, version_visible=True)
                if transport:
                    verify_resolved(domain, tls, ca, transport)
        assert external_key() == external
        print(f"{domain} on loopback: verified TLS 1.2/1.3 with a private CA at each HSTS stage.")
        print(f"Matched nginx on {len(snapshots)} HSTS/browser policies, including both undo orders and v1 migration.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--domain", type=hostname, default="app.test", help="hostname resolved only on loopback")
    for tool in ("barbican", "nginx"):
        parser.add_argument("--" + tool, type=Path, required=True)
    run(parser.parse_args())

"""Issue local certificates for all seven generated site types sharing HTTP and HTTPS ports."""

import argparse
from contextlib import ExitStack
from http.client import HTTPConnection, HTTPResponse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
from urllib.request import urlopen
from unittest.mock import patch

from certbot_webroot import authority, ports, process

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "compat"))
from php_fpm import pool


class Origin(BaseHTTPRequestHandler):
    def do_GET(self):
        data = self.headers["Host"].encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    do_HEAD = do_GET

    def log_message(self, *_):
        pass


KINDS = ("static", "php", "laravel", "wordpress", "proxy", "python", "redirect")


def verify_security_transport(issuer, http, https, secured, redirect_status=308, hsts=False):
    expected = {
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "SAMEORIGIN",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
        "Content-Security-Policy-Report-Only": "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'self'",
    }

    def check_fields(response, enabled, transport=False):
        for field, value in expected.items():
            assert response.headers.get_all(field, []) == ([value] if enabled else []), field
        assert response.getheader("Content-Security-Policy") is None
        assert response.headers.get_all("Strict-Transport-Security", []) == (["max-age=300"] if transport else [])

    for version, label in (
        (ssl.TLSVersion.TLSv1_2, "TLSv1.2"),
        (ssl.TLSVersion.TLSv1_3, "TLSv1.3"),
    ):
        context = ssl.create_default_context(cafile=str(issuer))
        context.minimum_version = context.maximum_version = version
        for host, path, status, protected in (
            ("static.example.test", "/", 200, secured),
            ("www.static.example.test", "/missing", 404, secured),
            ("php.example.test", "/", 200, False),
        ):
            with socket.create_connection(("127.0.0.1", https), timeout=5) as raw:
                with context.wrap_socket(raw, server_hostname=host) as sock:
                    assert sock.version() == label
                    sock.sendall(
                        f"HEAD {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
                    )
                    with HTTPResponse(sock, method="HEAD") as reply:
                        reply.begin()
                        assert reply.status == status
                        check_fields(reply, protected, hsts and host != "php.example.test")
    conn = HTTPConnection("127.0.0.1", http, timeout=5)
    try:
        conn.request("HEAD", "/", headers={"Host": "static.example.test"})
        with conn.getresponse() as redirect:
            assert redirect.status == redirect_status
            check_fields(redirect, False)
    finally:
        conn.close()


def verify_profile_response(ca, https):
    name = "profile.example.test"
    with socket.create_connection(("127.0.0.1", https), timeout=5) as raw:
        with ca.wrap_socket(raw, server_hostname=name) as sock:
            sock.sendall(f"GET / HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n".encode())
            with HTTPResponse(sock) as reply:
                reply.begin()
                assert reply.status == 200 and reply.read() == b"profile"
                assert reply.getheader("Strict-Transport-Security") == "max-age=300"


def verify_profile(cli, base, http, https, directory, trust, ca, nginx, conf):
    name = "profile.example.test"
    root = base / "profile"
    root.mkdir(mode=0o755)
    (root / "index.html").write_bytes(b"profile")
    common = ["site", "new", name, "--type", "static", "--root", root,
              "--listen", f"127.0.0.1:{http}", "--https-port", str(https), "--ca", directory, "--ca-bundle", trust]
    bare = cli(*common, "--dry-run")["diff"].split("--- /dev/null", 2)[1]
    expected = "".join(line[1:] for line in bare.splitlines(keepends=True)
                       if line.startswith("+") and not line.startswith("+++ ")).encode()
    secured = [*common, "--secure", "intermediate", "--yes"]
    preview = cli(*secured, "--dry-run")
    assert "max-age=300" in preview["diff"] and preview["id"] is None
    created = cli(*secured)
    assert created["action"] == "created"
    assert cli(*secured)["action"] == "unchanged"
    assert json.loads((base / "state/history" / created["id"] / "manifest.json").read_text())["version"] == 2
    site = base / "sites-available" / (name + ".conf")
    first = site.read_bytes()
    report = cli("audit", name, "--fail-on", "low")["sites"][0]
    assert report["score"] == 100 and not report["findings"], report
    subprocess.run([nginx, *conf, "-t"], check=True, capture_output=True)
    verify_profile_response(ca, https)
    cli("secure", name, "--undo", "--yes")
    assert site.read_bytes() == expected
    cli("secure", name, "--profile", "intermediate", "--allow-methods", "GET,HEAD", "--yes")
    assert site.read_bytes() == first
    assert cli("secure", name, "--profile", "intermediate", "--allow-methods", "GET,HEAD", "--yes")["action"] == "unchanged"

def run(args, automatic):
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="bc-seven-") as tmp, ExitStack() as stack:
        base = Path(tmp).resolve()
        http, https = ports(2)
        for folder in ("logs", "fallback", "sites-enabled", "sites-available"):
            (base / folder).mkdir()
        (base / "fallback/index.html").write_bytes(b"default")
        ctl = base / "ctl"
        env = dict(
            os.environ, BARBICAN_STATE_DIR=str(base / "state"), BARBICAN_CONTROL_SOCKET=str(ctl)
        )
        stack.enter_context(patch.dict(os.environ, env))
        config = base / "main.conf"
        config.write_text(
            f"pid logs/server.pid; error_log stderr; events {{}} http {{ access_log off; "
            f"server {{ listen 127.0.0.1:{http}; server_name default.test; root fallback; }} "
            "include sites-enabled/*.conf; }"
        )
        conf = ["-p", str(base) + "/", "-c", config]
        fpm = base / "php.sock"
        stack.enter_context(pool(args.php_fpm, base, str(fpm), True))
        origin = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), Origin))
        thread = threading.Thread(target=origin.serve_forever)
        thread.start()
        stack.callback(thread.join)
        stack.callback(origin.shutdown)
        directory, trust = stack.enter_context(
            authority(base, args.pebble, args.challtestsrv, http, https)
        )
        management = json.loads((base / "pebble.json").read_text())["pebble"][
            "managementListenAddress"
        ]
        with urlopen(
            f"https://{management}/roots/0",
            context=ssl.create_default_context(cafile=str(trust)),
            timeout=5,
        ) as r:
            issuer = base / "issuer.pem"
            issuer.write_bytes(r.read())
            ca = ssl.create_default_context(cafile=str(issuer))

        def cli(*argv):
            r = subprocess.run(
                [args.barbican, *argv, *conf, "--json"], capture_output=True, timeout=90
            )
            assert r.returncode == 0, (argv[:4], r.stderr.decode(errors="replace")[-1000:])
            return json.loads(r.stdout)

        def fetch(host):
            with socket.create_connection(("127.0.0.1", https), timeout=5) as raw:
                with ca.wrap_socket(raw, server_hostname=host) as sock:
                    peer = sock.getpeercert(binary_form=True)
                    sock.sendall(
                        f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
                    )
                    r = HTTPResponse(sock)
                    r.begin()
                    return peer, r.status, r.getheader("Location"), r.read()

        def verify(kind):
            host = kind + ".example.test"
            alias = "www." + host
            path = base / "managed-certificates" / (host + ".fullchain.pem")
            first = (
                path.read_text().split("-----END CERTIFICATE-----", 1)[0]
                + "-----END CERTIFICATE-----"
            )
            expected = ssl.PEM_cert_to_DER_cert(first)
            for name in (host, alias):
                leaf, code, location, body = fetch(name)
                assert leaf == expected, (kind, name, "wrong TLS identity")
                if kind == "redirect":
                    assert code == 308 and location == "https://target.example.test/"
                else:
                    assert (
                        code == 200
                        and body == (name if kind in ("proxy", "python") else kind).encode()
                    ), (name, code, body[:100])

        def verify_redirect(host, name, status):
            path = "/some/path?x=1&x=2&v=%2F"
            for method in ("GET", "POST"):
                conn = HTTPConnection("127.0.0.1", http, timeout=5)
                try:
                    conn.request(method, path, headers={"Host": name})
                    response = conn.getresponse()
                    assert (response.status, response.getheader("Location")) == (
                        status,
                        f"https://{host}:{https}{path}",
                    ), (name, method)
                finally:
                    conn.close()

        def verify_redirect_and_h2(kind, status=308):
            host = kind + ".example.test"
            for name in (host, "www." + host):
                verify_redirect(host, name, status)
                result = subprocess.run(
                    [
                        "/usr/bin/curl",
                        "--noproxy",
                        "*",
                        "--http2",
                        "--cacert",
                        issuer,
                        "--resolve",
                        f"{name}:{https}:127.0.0.1",
                        "-sS",
                        "--max-time",
                        "5",
                        "-w",
                        "\\n%{http_version} %{http_code} %{redirect_url}",
                        f"https://{name}:{https}/",
                    ],
                    capture_output=True,
                    check=True,
                )
                payload, metadata = result.stdout.rsplit(b"\n", 1)
                if kind == "redirect":
                    assert metadata == b"2 308 https://target.example.test/", (name, metadata)
                else:
                    assert (
                        metadata == b"2 200 "
                        and payload == (name if kind in ("proxy", "python") else kind).encode()
                    ), (name, metadata, payload[:100])

        editor = base / "edit-https"
        editor.write_text('#!/bin/sh\nexec cp "$TEST_HTTPS_PREVIEW" "$1"\n')
        editor.chmod(0o700)
        combined_redirect = None
        with process([args.barbican, *conf], http, base / "barbican.log", env):
            for kind in KINDS:
                name = kind + ".example.test"
                root = base / kind
                public = root / "public" if kind == "laravel" else root
                public.mkdir(parents=True)
                options = []
                if kind in ("php", "wordpress", "laravel"):
                    (public / "index.php").write_text(f"<?php echo '{kind}';")
                    options = ["--php-fpm", fpm]
                elif kind == "static":
                    (public / "index.html").write_text(kind)
                else:
                    options = [
                        "--upstream",
                        "https://target.example.test"
                        if kind == "redirect"
                        else f"127.0.0.1:{origin.server_port}",
                    ]
                alias = "www." + name
                new_args = [
                    "site",
                    "new",
                    name,
                    "--type",
                    kind,
                    "--root",
                    root,
                    "--listen",
                    f"127.0.0.1:{http}",
                    "--aliases",
                    alias,
                    *options,
                ]
                if kind == "static":
                    default = cli(*new_args, "--https", "auto", "--dry-run")
                    assert "    listen 127.0.0.1:443 ssl;" in default["diff"]
                    assert f"https://{name}$request_uri;" in default["diff"]
                    for flags in (
                        ["--https-port", str(http), "--dry-run"],
                        ["--https-port", "0", "--dry-run"],
                        ["--https", "off", "--https-port", str(https), "--dry-run"],
                    ):
                        rejected = subprocess.run(
                            [args.barbican, *new_args, *flags, *conf], capture_output=True
                        )
                        assert rejected.returncode != 0, flags
                    assert (
                        not (base / "state").exists()
                        and not (base / "managed-certificates").exists()
                    )
                preview = cli(*new_args, "--https-port", str(https), "--dry-run")
                assert preview["action"] == "would_configure_https" and preview["id"] is None
                assert not (base / "sites-available" / (name + ".conf")).exists()
                assert not (base / "sites-enabled" / (name + ".conf")).is_symlink()
                assert not (base / "managed-certificates" / (name + ".fullchain.pem")).exists()
                change = preview["diff"].split("--- /dev/null", 2)[1]
                site = "".join(
                    line[1:]
                    for line in change.splitlines(keepends=True)
                    if line.startswith("+") and not line.startswith("+++ ")
                )
                begin = "# barbican:begin site v1\n"
                end = "# barbican:end site\n"
                assert site.startswith(begin) and site.endswith(end)
                (base / (name + ".preview")).write_text(site[len(begin) : -len(end)])
                if automatic:
                    issue_args = [
                        *new_args,
                        "--ca",
                        directory,
                        "--ca-bundle",
                        trust,
                        "--https-port",
                        str(https),
                    ]
                    created = cli(*issue_args)
                    assert created["action"] == "created"
                    record = base / "state/history" / created["id"] / "manifest.json"
                    assert json.loads(record.read_text())["version"] == 2
                    count = len(list(record.parent.parent.iterdir()))
                    assert cli(*issue_args)["action"] == "unchanged"
                    assert len(list(record.parent.parent.iterdir())) == count
                    verify(kind)
                    if kind == "static":
                        cli("rollback", created["id"])
                        assert not (base / "sites-enabled" / (name + ".conf")).is_symlink()
                        assert not (
                            base / "managed-certificates" / (name + ".fullchain.pem")
                        ).exists()
                        assert cli(*issue_args)["action"] == "created"
                    continue
                new = cli(*new_args, "--https", "off")
                assert new["action"] == "created"
                cert = cli(
                    "cert",
                    "issue",
                    name,
                    alias,
                    "--ca",
                    directory,
                    "--ca-bundle",
                    trust,
                    "--https-port",
                    str(https),
                )
                assert cert["certificates"][0]["action"] == "issued"
                verify(kind)
            for kind in KINDS:
                verify(kind)
                name = kind + ".example.test"
                if not automatic:
                    if kind == "static":
                        combined = base / "sites-available" / (name + ".conf")
                        baseline = combined.read_bytes()
                        assert (
                            cli("secure", name, "--only", "redirect", "--yes")["action"]
                            == "secured"
                        )
                        combined_redirect = combined.read_bytes()
                        verify_redirect(name, "www." + name, 301)
                        verify(kind)
                        assert (
                            cli("secure", name, "--undo", "redirect", "--yes")["action"] == "undone"
                        )
                        assert combined.read_bytes() == baseline
                    with patch.dict(
                        os.environ,
                        EDITOR=str(editor),
                        TEST_HTTPS_PREVIEW=str(base / (name + ".preview")),
                    ):
                        edit = cli("site", "edit", name)
                    assert edit["action"] == "edited"
                expected = (base / (name + ".preview")).read_text()
                assert (
                    base / "sites-available" / (name + ".conf")
                ).read_text() == begin + expected + end
                verify_redirect_and_h2(kind)
            static_file = base / "sites-available/static.example.test.conf"
            before_secure = static_file.read_bytes()
            if automatic:
                assert (
                    cli("secure", "static.example.test", "--only", "headers", "--yes")["action"]
                    == "secured"
                )
                verify_redirect_and_h2("static")
                verify_security_transport(issuer, http, https, True)
            if automatic:
                report = cli("doctor")
                assert report["healthy"]
                certs = [row for row in report["checks"] if row["check"] == "certificate"]
                assert len(certs) == len(KINDS) and all(
                    c["status"] in ("ok", "warning") for c in certs
                )
                keys = [row for row in report["checks"] if row["check"] == "key_permissions"]
                assert len(keys) == len(KINDS) and all(
                    k["status"] == "ok" and f"authenticated service UID {os.geteuid()}," in k["detail"]
                    for k in keys
                )
                key = base / "managed-certificates/static.example.test.key.pem"
                initial = key.stat()
                payload = key.read_bytes()
                assert initial.st_mode & 0o7777 == 0o600 and initial.st_uid == os.geteuid()
                site_bytes = static_file.read_bytes()
                try:
                    key.chmod(0o644)
                    bad = subprocess.run(
                        [args.barbican, "doctor", *conf, "--json"], capture_output=True
                    )
                    assert bad.returncode and any(
                        c["check"] == "key_permissions" and c["status"] == "error"
                        for c in json.loads(bad.stdout)["checks"]
                    )
                    site = "static.example.test"
                    renewal = subprocess.run(
                        [args.barbican, "cert", "renew", site, "--force", *conf, "--json"],
                        capture_output=True, timeout=15
                    )
                    assert renewal.returncode and b"mode 0600" in renewal.stderr
                    preview = cli("secure", site, "--only", "fs", "--dry-run")
                    assert "0644 -> 0600" in preview["diff"] and str(key) in preview["diff"]
                    assert key.stat().st_mode & 0o7777 == 0o644
                    secured = cli("secure", site, "--only", "fs", "--yes")
                    stat = key.stat()
                    assert (stat.st_ino, stat.st_uid, stat.st_gid) == (
                        initial.st_ino, initial.st_uid, initial.st_gid
                    )
                    assert stat.st_mode & 0o7777 == 0o600 and key.read_bytes() == payload
                    assert cli("doctor")["healthy"]
                    assert cli("secure", site, "--only", "fs", "--yes")["action"] == "unchanged"
                    history = base / "state/history" / secured["id"]
                    record = json.loads((history / "manifest.json").read_text())
                    assert record["version"] == 3 and any(
                        entry.get("kind") == {"managed_acme_key": {"service_uid": initial.st_uid}}
                        for entry in record["permissions"]
                    )
                    assert all(payload not in f.read_bytes() for f in history.iterdir() if f.is_file())
                    profile = key.parent / (site + ".json")
                    saved = profile.with_suffix(".saved")
                    profile.rename(saved)
                    try:
                        denied = subprocess.run([args.barbican, "rollback", secured["id"], *conf, "--dry-run"], capture_output=True)
                        assert denied.returncode and b"custody" in denied.stderr
                        assert key.stat().st_mode & 0o7777 == 0o600
                    finally:
                        saved.rename(profile)
                    undo = cli("secure", site, "--undo", "fs", "--yes")
                    assert key.stat().st_mode & 0o7777 == 0o644 and static_file.read_bytes() == site_bytes
                    cli("rollback", undo["id"])
                    assert key.stat().st_mode & 0o7777 == 0o600
                    cli("rollback", secured["id"])
                    assert key.stat().st_mode & 0o7777 == 0o644 and static_file.read_bytes() == site_bytes
                    assert key.read_bytes() == payload
                finally:
                    key.chmod(0o600)
            if automatic:
                assert (
                    cli("secure", "static.example.test", "--only", "hide", "--yes")["action"]
                    == "secured"
                )
                assert (
                    cli(
                        "secure",
                        "static.example.test",
                        "--only",
                        "methods",
                        "--allow-methods",
                        "GET,HEAD",
                        "--yes",
                    )["action"]
                    == "secured"
                )
                for action in ("secured", "unchanged"):
                    assert (
                        cli("secure", "static.example.test", "--only", "redirect", "--yes")[
                            "action"
                        ]
                        == action
                    )
                verify_redirect_and_h2("static", 301)
                cli("secure", "static.example.test", "--only", "hsts", "--yes")
                verify_security_transport(issuer, http, https, True, 301, hsts=True)
            old_leaf = fetch("static.example.test")[0]
            renewed = cli("cert", "renew", "static.example.test", "--force")
            assert fetch("static.example.test")[0] != old_leaf
            assert renewed["certificates"][0]["action"] == "renewed"
            if automatic:
                assert key.stat().st_uid == initial.st_uid and key.stat().st_mode & 0o7777 == 0o600
                assert (
                    cli("secure", "static.example.test", "--undo", "headers", "--yes")["action"]
                    == "undone"
                )
                assert (
                    cli("secure", "static.example.test", "--undo", "hide", "--yes")["action"]
                    == "undone"
                )
                assert (
                    cli("secure", "static.example.test", "--undo", "methods", "--yes")["action"]
                    == "undone"
                )
                assert (
                    cli("secure", "static.example.test", "--undo", "redirect", "--yes")["action"]
                    == "undone"
                )
                verify_security_transport(issuer, http, https, False, hsts=True)
                cli("secure", "static.example.test", "--undo", "hsts", "--yes")
                assert static_file.read_bytes() == before_secure
                verify_security_transport(issuer, http, https, False)
            for kind in KINDS:
                verify(kind)
                verify_redirect_and_h2(kind)
            if automatic:
                verify_profile(cli, base, http, https, directory, trust, ca, args.nginx, conf)
                broken = "unavailable.example.test"
                args_new = [
                    args.barbican,
                    "site",
                    "new",
                    broken,
                    "--type",
                    "proxy",
                    "--upstream",
                    "unix:" + str(base / "absent.sock"),
                    "--root",
                    base / "static",
                    "--listen",
                    f"127.0.0.1:{http}",
                    "--https-port",
                    str(https),
                    "--ca",
                    directory,
                    "--ca-bundle",
                    trust,
                    *conf,
                ]
                failed = subprocess.run(args_new, capture_output=True, timeout=90)
                assert failed.returncode and b"rolled back" in failed.stderr, failed.stderr
                assert not list((base / "managed-certificates").glob(broken + ".*"))
                assert not (base / "sites-enabled" / (broken + ".conf")).is_symlink()
                verify("static")
                # Stop the CLI after it has activated HTTP, while its private CA handshake is waiting.
                interrupted = "interrupted.example.test"
                with socket.socket() as stalled:
                    stalled.bind(("127.0.0.1", 0))
                    stalled.listen(1)
                    stalled.settimeout(20)
                    args_new[args_new.index(broken)] = interrupted
                    args_new[args_new.index(directory)] = (
                        f"https://127.0.0.1:{stalled.getsockname()[1]}/dir"
                    )
                    with subprocess.Popen(
                        args_new, stdout=subprocess.PIPE, stderr=subprocess.PIPE
                    ) as client:
                        try:
                            connection, _ = stalled.accept()
                            with connection:
                                client.kill()
                        finally:
                            client.kill()
                            client.wait(timeout=5)
                pending = [
                    m.parent.name
                    for m in (base / "state/history").glob("*/manifest.json")
                    if json.loads(m.read_text())["status"] == "prepared"
                ]
                assert len(pending) == 1
        if automatic:
            with process([args.barbican, *conf], http, base / "restart.log", env):
                restored = cli("rollback", pending[0])
                assert restored["action"] == "rolled_back"
                assert not (base / "sites-available" / (interrupted + ".conf")).exists()
                assert not (base / "sites-enabled" / (interrupted + ".conf")).is_symlink()
                verify("static")
                assert (
                    cli("secure", "static.example.test", "--only", "headers", "--yes")["action"]
                    == "secured"
                )
                verify_security_transport(issuer, http, https, True)
                assert (
                    cli("secure", "static.example.test", "--only", "redirect", "--yes")["action"]
                    == "secured"
                )
        check = subprocess.run([args.nginx, *conf, "-t"], capture_output=True)
        assert check.returncode == 0, check.stderr
        with process([args.nginx, *conf, "-g", "daemon off;"], http, base / "nginx.log"):
            if automatic:
                verify_profile_response(ca, https)
                verify_security_transport(issuer, http, https, True, 301)
            for kind in KINDS:
                verify(kind)
                verify_redirect_and_h2(kind, 301 if automatic and kind == "static" else 308)
        if combined_redirect is not None:
            static_file.write_bytes(combined_redirect)
            with process(
                [args.nginx, *conf, "-g", "daemon off;"], http, base / "nginx-combined.log"
            ):
                for name in ("static.example.test", "www.static.example.test"):
                    verify_redirect("static.example.test", name, 301)
                verify("static")
        print(
            f"Seven {'single-command' if automatic else 'two-step'} deployments served all fourteen verified SNI names under both servers, with HTTPS redirects, HTTP/2 and Pebble HTTP-01 renewal."
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for tool in ("barbican", "nginx", "php-fpm", "pebble", "challtestsrv"):
        parser.add_argument("--" + tool, type=Path, required=True)
    args = parser.parse_args()
    for automatic in (True, False):
        run(args, automatic)

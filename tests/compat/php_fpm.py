"""Serve the same PHP application directly through nginx and Barbican."""
import argparse
from contextlib import contextmanager
import hashlib
from http.client import HTTPConnection
import json
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time

from tls_http import keypair, running

SHARED = Path(__file__).resolve().parents[1] / "configs/shared"
SCRIPT = """<?php
header('Content-Type: application/json');
header('X-Powered-By: PHP fixture');
header('X-App: unchanged');
header('Set-Cookie: one=1', false);
header('Set-Cookie: two=2', false);
http_response_code(201);
$fields = ['SCRIPT_FILENAME','SCRIPT_NAME','PATH_INFO','DOCUMENT_URI','DOCUMENT_ROOT','QUERY_STRING',
           'REQUEST_METHOD','REQUEST_URI','SERVER_NAME','SERVER_ADDR','SERVER_PORT','REMOTE_ADDR',
           'SERVER_PROTOCOL','CONTENT_LENGTH','CONTENT_TYPE','HTTP_X_TEST','HTTP_PROXY','HTTPS'];
$result = [];
foreach ($fields as $key) $result[$key] = $_SERVER[$key] ?? null;
$result['remote_port_valid'] = intval($_SERVER['REMOTE_PORT']) > 0;
$result['payload'] = hash('sha256', file_get_contents('php://input'));
echo json_encode($result, JSON_UNESCAPED_SLASHES);
"""


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@contextmanager
def pool(binary, base, address, unix):
    conf = base / "pool.conf"
    conf.write_text(f"""[global]
error_log = {base}/fpm.log
daemonize = no
[site]
listen = {address}
pm = static
pm.max_children = 2
security.limit_extensions = .php
php_admin_flag[expose_php] = off
""")
    with subprocess.Popen([binary, "-F", "-y", conf], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as proc:
        try:
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    raise RuntimeError(proc.stderr.read().decode())
                if unix and Path(address).exists():
                    break
                if not unix:
                    with socket.socket() as sock:
                        if sock.connect_ex(("127.0.0.1", int(address.split(":")[1]))) == 0:
                            break
                time.sleep(.025)
            else:
                log = base / "fpm.log"
                detail = log.read_text() if log.exists() else "no pool log yet"
                raise TimeoutError(f"PHP-FPM failed to listen on {address}: {detail}")
            yield
        finally:
            proc.terminate()
            proc.wait(timeout=5)


def verify_socket_replacement(php_fpm, base, active, sandboxed, get_status, cmd):
    other = base / "other.sock"
    saved = base / "original.sock"
    pool_dir = base / "second-pool"
    pool_dir.mkdir(exist_ok=True)
    with pool(php_fpm, pool_dir, str(other), True):
        # Both sockets accept connections from the frontend UID.
        with socket.socket(socket.AF_UNIX) as probe:
            probe.connect(str(other))
        active.rename(saved)
        try:
            other.rename(active)
            try:
                assert get_status() == (502 if sandboxed else 201)
                if sandboxed:
                    log = base / "logs/error.log"
                    offset = log.stat().st_size
                    subprocess.run([*cmd, "-s", "reload"], check=True, capture_output=True, timeout=5)
                    for _ in range(150):
                        if b"changing sandbox permissions requires a restart" in log.read_bytes()[offset:]:
                            break
                        time.sleep(.025)
                    else:
                        raise AssertionError("reload accepted a replacement PHP pool inode")
            finally:
                active.rename(other)
        finally:
            saved.rename(active)
        assert get_status() == 201


def exercise(args):
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="bc-php-") as tmp:
        base = Path(tmp).resolve()
        html = base / "html"
        html.mkdir()
        (base / "logs").mkdir(mode=0o700)
        (html / "index.php").write_text(SCRIPT)
        (html / "large.php").write_text("<?php echo str_repeat('x', 160000);")
        indexed = html / "indexed"
        indexed.mkdir()
        (indexed / "index.php").write_text(SCRIPT)
        (html / "redirect.php").write_text("<?php header('Location: /static.txt');")
        (html / "oversize.php").write_text("<?php echo str_repeat('x', 1048577);")
        (html / "static.txt").write_text("ordinary file")
        (html / "hidden.php").symlink_to(base / "external.php")
        (base / "external.php").write_text("<?php echo 'outside';")
        shutil.copytree(SHARED, base, dirs_exist_ok=True)
        listen, tcp, unavailable, tls = port(), port(), port(), port()
        cert, key = keypair(base, "localhost")
        config = base / "site.conf"
        def request(conn, method, path, body=None, headers=None):
            conn.request(method, path, body, headers={"Host": "app.test", **(headers or {})})
            resp = conn.getresponse()
            return resp.status, resp.headers, resp.read()
        # A bound socket with no listener yields 502 while still naming a real inode.
        stale = base / "inactive.sock"
        with socket.socket(socket.AF_UNIX) as inactive:
            inactive.bind(str(stale))
        for unix in (True, False):
            addr = str(base / "fpm.sock") if unix else f"127.0.0.1:{tcp}"
            upstream = "unix:" + addr if unix else addr
            inactive_endpoint = f"unix:{stale}" if unix else f"127.0.0.1:{unavailable}"
            shared = base / "site-locations.conf"
            shared.write_text(rf"""
                location / {{ try_files $uri $uri/ /index.php?$query_string; }}
                location /indexed/ {{ fastcgi_hide_header Set-Cookie; include fastcgi_params; fastcgi_param SCRIPT_FILENAME $realpath_root$fastcgi_script_name; fastcgi_index index.php; fastcgi_pass {upstream}; }}
                location = /unavailable.php {{ include fastcgi.conf; fastcgi_pass {inactive_endpoint}; }}
                location ~ \.php(/|$) {{ include snippets/fastcgi-php.conf; fastcgi_pass {upstream}; }}
            """)
            limits = "" if unix else "limit_conn_zone $binary_remote_addr zone=php:1m; limit_conn php 8;"
            config.write_text(f"""events {{}} http {{ {limits} root {html}; index index.php; fastcgi_hide_header x-POWERED-by;
                server {{ listen 127.0.0.1:{listen}; server_name app.test; include site-locations.conf; }}
                server {{ listen 127.0.0.1:{tls} ssl; http2 on; ssl_certificate {cert}; ssl_certificate_key {key};
                          server_name app.test; fastcgi_hide_header X-App; include site-locations.conf; }}
            }}""")
            (html / "unavailable.php").write_text(SCRIPT)
            expected = []
            with pool(args.php_fpm, base, addr, unix):
                profiles = [(args.nginx, False), (args.barbican, False)]
                if (args.sandbox_unix if unix else args.sandbox_tcp):
                    profiles.append((args.barbican, True))
                for binary, sandboxed in profiles:
                    active = config
                    if sandboxed:
                        directory = base / ("conf-unix" if unix else "conf-tcp")
                        shutil.copytree(SHARED, directory)
                        shutil.copyfile(shared, directory / shared.name)
                        active = directory / config.name
                        shutil.copyfile(config, active)
                    cmd = [binary, "-p", str(base) + "/", "-c", active]
                    if sandboxed:
                        cmd += ["-g", "barbican_sandbox on;"]
                    check = subprocess.run([*cmd, "-t"], capture_output=True)
                    assert check.returncode == 0, (binary, check.stderr)
                    cases = []
                    with running(cmd + (["-g", "daemon off;"] if binary == args.nginx else []), listen):
                        conn = HTTPConnection("127.0.0.1", listen, timeout=6)
                        data = bytes(range(256)) * 550
                        for method, path, body, status in [
                            ("GET", "/index.php?a=one%20two", None, 201),
                            ("GET", "/", None, 201),
                            ("GET", "/index.php/detail/42?q=ok", None, 201),
                            ("GET", "/front/controller?x=1", None, 201),
                            ("POST", "/index.php", data, 201),
                            ("POST", "/?name=Alice", data, 201),
                            ("POST", "/front/controller?x=1", data, 201),
                            ("HEAD", "/index.php", None, 201),
                            ("GET", "/indexed/", None, 201),
                            ("GET", "/redirect.php", None, 302),
                            ("GET", "/large.php", None, 200),
                            ("GET", "/missing.php", None, 404),
                            ("GET", "/unavailable.php", None, 502),
                            ("GET", "/static.txt", None, 200),
                        ]:
                            code, headers, payload = request(conn, method, path, body, {"X-Test": "hello", **(
                                {"Content-Type": "application/octet-stream"} if body else {})})
                            assert code == status, (binary, method, path, code, payload[:200])
                            if code == 201:
                                local = path == "/indexed/"
                                assert headers.get_all("Set-Cookie", []) == ([] if local else ["one=1", "two=2"])
                                assert headers.get_all("X-Powered-By", []) == (["PHP fixture"] if local else [])
                                assert headers.get_all("X-App") == ["unchanged"]
                                if method == "HEAD":
                                    assert not payload
                                else:
                                    reply = json.loads(payload)
                                    assert reply["remote_port_valid"] and reply["SCRIPT_FILENAME"] == str((indexed if path == "/indexed/" else html) / "index.php")
                                    assert reply["payload"] == hashlib.sha256(body or b"").hexdigest()
                                    payload = reply
                            elif path == "/redirect.php":
                                assert headers["Location"] == "/static.txt"
                            elif path == "/large.php":
                                assert payload == b"x" * 160000
                            elif path == "/static.txt":
                                assert payload == b"ordinary file"
                            cases.append((code, payload if code < 400 else None))
                        curl = subprocess.run(["/usr/bin/curl", "--noproxy", "*", "--http2", "--cacert", cert,
                                               "-fsS", "--max-time", "5", "--data-binary", "@-", "-D", str(base / "headers.txt"), "-H", "Host: app.test",
                                               f"https://localhost:{tls}/index.php"], input=data, capture_output=True)
                        assert curl.returncode == 0, (binary, curl.stderr)
                        fields = (base / "headers.txt").read_text().lower().splitlines()
                        assert "x-powered-by: php fixture" in fields and "x-app: unchanged" not in fields
                        secure = json.loads(curl.stdout)
                        assert secure["HTTPS"] == "on" and secure["SERVER_PROTOCOL"] == "HTTP/2.0"
                        assert secure["payload"] == hashlib.sha256(data).hexdigest()
                        cases.append((201, secure))
                        if binary == args.barbican:
                            code, _, payload = request(conn, "GET", "/index.php", headers={"Proxy": "untrusted"})
                            assert code == 201 and json.loads(payload)["HTTP_PROXY"] is None
                            assert request(conn, "GET", "/oversize.php")[0] == 502
                            assert request(conn, "GET", "/hidden.php")[0] in (403, 404)
                        if args.sandbox_unix and unix and (sandboxed or binary == args.nginx):
                            verify_socket_replacement(args.php_fpm, base, Path(addr), sandboxed,
                                                      lambda: request(conn, "GET", "/index.php")[0], cmd)
                        if sandboxed and not unix:
                            configured = active.parent / shared.name
                            # Reserve a distinct, reachable port outside the startup grants.
                            with socket.socket() as extra:
                                extra.bind(("127.0.0.1", 0))
                                extra.listen()
                                endpoint = f"127.0.0.1:{extra.getsockname()[1]}"
                                assert endpoint not in configured.read_text()
                                configured.write_text(configured.read_text().replace(upstream, endpoint))
                                reload = subprocess.run([*cmd, "-s", "reload"], capture_output=True)
                                assert reload.returncode == 0, reload.stderr
                                error_log = base / "logs/error.log"
                                for _ in range(150):
                                    if "changing sandbox permissions requires a restart" in error_log.read_text():
                                        break
                                    time.sleep(.025)
                                else:
                                    raise AssertionError("reload did not report the change to the pool grant")
                                assert request(conn, "GET", "/index.php")[0] == 201
                        conn.close()
                    if binary == args.nginx:
                        expected = cases
                    else:
                        for index, (actual, oracle) in enumerate(zip(cases, expected)):
                            assert actual == oracle, (index, actual, oracle)
                        if sandboxed:
                            print(f"Sandboxed {'Unix' if unix else 'TCP'} PHP-FPM: {len(cases)} application responses matched nginx.")
            print(f"PHP-FPM over {'Unix' if unix else 'TCP'}: {len(expected)} application responses matched nginx.")

        import php_keepalive
        with pool(args.php_fpm, base, str(base / "keep.sock"), True):
            php_keepalive.exercise(args, base, html, listen, port(), base / "keep.sock")

        for field in ("Content-Length", "X-Accel-Redirect", "X-$host", '"X-Bad Field"'):
            config.write_text(f"events {{}} http {{ fastcgi_hide_header {field}; "
                              f"server {{ listen 127.0.0.1:{listen}; root {html}; }} }}")
            result = subprocess.run([args.barbican, "-p", base, "-c", config, "-t"], capture_output=True)
            assert result.returncode and str(config).encode() in result.stderr, field

        for endpoint, filename in [
            ("192.0.2.1:9000", "$request_filename"),
            ("unix:relative.sock", "$request_filename"),
            ("127.0.0.1:9000", "$arg_file"),
        ]:
            config.write_text(f"""events {{}} http {{ server {{
                listen 127.0.0.1:{listen}; root {html}; location / {{
                    fastcgi_param SCRIPT_FILENAME {filename}; fastcgi_pass {endpoint};
                }} }} }}""")
            check = subprocess.run([args.barbican, "-p", base, "-c", config, "-t"], capture_output=True)
            assert check.returncode != 0 and str(config).encode() in check.stderr, (endpoint, check.stderr)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sandbox-tcp", action="store_true")
    parser.add_argument("--sandbox-unix", action="store_true")
    for tool in ("barbican", "nginx", "php-fpm"):
        parser.add_argument("--" + tool, required=True, type=Path)
    exercise(parser.parse_args())

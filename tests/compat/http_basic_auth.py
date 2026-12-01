"""Verify Basic authentication on static files, internal redirects and a local HTTP origin."""
import argparse
from base64 import b64encode
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
from threading import Thread

from php_fpm import port
from static_http import running
from tls_http import keypair


def entry(password):
    hashed = subprocess.check_output(
        ["php", "-r", 'echo password_hash(stream_get_contents(STDIN), PASSWORD_BCRYPT, ["cost"=>4]);'],
        input=password,
    )
    assert hashed.startswith(b"$2y$04$") and len(hashed) == 60
    return b"# generated test account\r\nreader:" + hashed + b":fixture\r\n"


def install(path, contents):
    new = path.with_suffix(".new")
    new.write_bytes(contents)
    new.chmod(0o600)
    os.replace(new, path)


def basic(password):
    return "Basic " + b64encode(b"reader:" + password).decode("ascii")


class Origin(BaseHTTPRequestHandler):
    def do_POST(self):
        data = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.received.append(data)
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_):
        pass


def exercise(binary, name, prefix, origin, http, https, accounts):
    (prefix / "logs").mkdir(exist_ok=True)
    root = prefix / "public"
    root.mkdir(exist_ok=True)
    for file in ("private", "open", "other", "inner", "denied", "missing", "notice"):
        (root / file).write_text(file)
    (first, original), (second, rotated) = accounts
    conf_dir = prefix / "conf"
    locations = conf_dir / "locations"
    locations.mkdir(parents=True, exist_ok=True)
    users, admins = conf_dir / "users", prefix / "admins"
    install(prefix / "users", rotated)
    install(locations / "users", rotated)
    (locations / "relative.conf").write_text('location = /relative { auth_basic_user_file users; }')
    (root / "relative").write_bytes(b"relative")
    install(users, original)
    install(admins, rotated)
    config = conf_dir / "main.conf"
    config.write_text(f"""events {{}} http {{ access_log off; root "{root}";
        auth_basic "Private area"; auth_basic_user_file "{users}";
        server {{ listen 127.0.0.1:{http}; server_name local;
            location = / {{ return 200 ready; }}
            location = /open {{ auth_basic off; }}
            include locations/relative.conf;
            location = /other {{ auth_basic_user_file "{admins}"; }}
            location = /inner {{ auth_basic Nested; }}
            location = /denied {{ deny all; }}
            location = /missing {{ auth_basic_user_file "{prefix}/absent"; }}
            location = /notice {{ auth_basic off; }}
            location = /with-error {{ error_page 401 /notice; }}
            location = /jump {{ auth_basic off; try_files /absent /private; }}
            location = /post {{ proxy_pass http://127.0.0.1:{origin.server_port}; }}
        }}
        server {{ listen 127.0.0.1:{https} ssl; http2 on; server_name localhost;
            ssl_certificate "{prefix}/tls.pem"; ssl_certificate_key "{prefix}/tls.key";
        }}
        server {{ listen 127.0.0.1:{http}; server_name public; auth_basic off; }}
    }}""")
    cmd = [binary, "-p", str(prefix) + "/", "-c", "conf/main.conf"]
    subprocess.run([*cmd, "-t"], check=True, capture_output=True)
    dump = subprocess.run([*cmd, "-T"], check=True, capture_output=True)
    assert b"location = /relative { auth_basic_user_file users; }" in dump.stdout
    if name == "nginx":
        cmd += ["-g", "daemon off;"]
    samples = []

    def request(path, auth=None, method="GET", host="local"):
        with closing(HTTPConnection("127.0.0.1", http, timeout=10)) as client:
            fields = {"Host": host}
            if auth is not None:
                fields["Authorization"] = auth
            client.request(method, "/" + path, headers=fields, body=b"example" if method == "POST" else None)
            resp = client.getresponse()
            body = resp.read()
            challenges = resp.headers.get_all("WWW-Authenticate") or []
            return resp.status, challenges, body

    def check(path, auth, status, realm=None, body=None, **kwargs):
        result, challenges, payload = request(path, auth, **kwargs)
        expected = [] if realm is None else [f'Basic realm="{realm}"']
        assert (result, challenges) == (status, expected), (name, path, result, challenges)
        if body is not None:
            assert payload == body, (name, path, status)
        samples.append((result, challenges, payload if body is not None else None))

    with running(cmd, http, name):
        realm = "Private area"
        one, two = basic(first), basic(second)
        for credentials in (None, "Bearer unknown", "Basic %", basic(b"incorrect"),
                            "Basic " + b64encode(b"other:" + first).decode()):
            check("private", credentials, 401, realm)
        check("private", one, 200, body=b"private")
        check("private", one.rstrip("=").replace("Basic ", "bAsIc  "), 200, body=b"private")
        check("private", None, 401, realm, body=b"", method="HEAD")
        check("open", None, 200, body=b"open")
        check("relative", one, 200, body=b"relative")
        check("relative", two, 401, realm)
        check("other", one, 401, realm)
        check("other", two, 200, body=b"other")
        check("inner", None, 401, "Nested")
        check("inner", one, 200, body=b"inner")
        check("private", None, 200, body=b"private", host="public")
        check("denied", one, 403)
        check("missing", one, 403)
        check("jump", None, 401, realm)
        check("jump", one, 200, body=b"private")
        check("with-error", None, 401, realm, body=b"notice")
        before = len(origin.received)
        check("post", None, 401, realm, method="POST")
        assert len(origin.received) == before
        check("post", one, 200, body=b"example", method="POST")
        assert origin.received[before:] == [b"example"]
        with ThreadPoolExecutor(max_workers=8) as clients:
            creds = [one, two] * 16
            rows = list(clients.map(lambda auth: request("private", auth), creds))
        assert [row[0] for row in rows] == [200, 401] * 16
        for auth, expected in ((None, 401), (one, 200), (two, 401)):
            result = subprocess.run(
                ["curl", "--silent", "--show-error", "--http2", "--noproxy", "*",
                 "--max-time", "8", "--cacert", prefix / "tls.pem", "-H", "@-",
                 "-o", os.devnull, "-w", "%{http_version} %{http_code}",
                 f"https://127.0.0.1:{https}/private"],
                input=f"Authorization: {auth}\n".encode() if auth else b"",
                capture_output=True, check=True,
            )
            assert result.stdout == f"2 {expected}".encode(), (name, result.stdout)
            samples.append((expected, "HTTP/2"))
        for variant in (b"$2a$", b"$2b$"):
            install(users, original.replace(b"$2y$", variant))
            check("private", one, 200, body=b"private")
        install(users, rotated)
        check("private", one, 401, realm)
        check("private", two, 200, body=b"private")
        check("relative", two, 200, body=b"relative")
        if name == "barbican":
            for contents in (b"reader:{PLAIN}example", b"reader:$2y$31$" + b"." * 53):
                install(users, contents)
                assert request("private", one)[0] == 500
            users.unlink()
            users.symlink_to(admins)
            assert request("private", two)[0] == 500
            users.unlink()
    if name == "barbican":
        original_config = config.read_text()
        for bad in ('auth_basic "$host";', 'auth_basic_user_file users-$host;', 'auth_basic off; auth_basic off;'):
            config.write_text(original_config.replace('auth_basic off;', bad, 1))
            result = subprocess.run([*cmd, "-t"], capture_output=True)
            assert result.returncode and b"main.conf:" in result.stderr and b"auth_basic" in result.stderr
        config.write_text(original_config)
    return samples


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", type=Path)
    parser.add_argument("--barbican", required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp, ThreadingHTTPServer(("127.0.0.1", 0), Origin) as server:
        server.received = []
        worker = Thread(target=server.serve_forever)
        worker.start()
        try:
            accounts = []
            for _ in range(2):
                password = secrets.token_hex(12).encode()
                accounts.append((password, entry(password)))
            keypair(Path(tmp), "tls")
            http, https = port(), port()
            while https == http:
                https = port()
            fixture = Path(tmp), server, http, https, accounts
            actual = exercise(args.barbican.resolve(), "barbican", *fixture)
            if args.nginx:
                expected = exercise(args.nginx.resolve(), "nginx", *fixture)
                assert actual == expected
            print(f"{len(actual)} Basic authentication cases and 32 mixed requests passed per server.")
        finally:
            server.shutdown()
            worker.join()

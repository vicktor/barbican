"""Compare managed method and private-path policies, including independent rollback."""

import argparse
from contextlib import closing
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "acme"))
from certbot_webroot import ports, process


def run(args):
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp).resolve()
        for sub in ("logs", "sites-available", "sites-enabled", "public"):
            (base / sub).mkdir()
        (port,) = ports(1)
        conf = base / "main.conf"
        conf.write_text(f"""events {{}} pid logs/daemon.pid; error_log stderr; http {{
            root "{base}/public"; access_log off;
            server {{ listen 127.0.0.1:{port}; server_name other.test; return 200 other; }}
            include sites-enabled/*.conf;
        }}""")
        site = base / "sites-available/app.test.conf"
        original = (
            f"# operator\n# barbican:begin site v1\nserver {{\n    listen 127.0.0.1:{port};\n    server_name app.test;\n"
            "    if ($request_method = POST) { return 200 posted; }\n    return 200 app;\n}\n# barbican:end site\n"
        ).encode()
        site.write_bytes(original)
        (base / "sites-enabled/app.test.conf").symlink_to("../sites-available/app.test.conf")
        config = ["-p", str(base) + "/", "-c", conf]
        env = dict(
            os.environ,
            BARBICAN_STATE_DIR=str(base / "state"),
            BARBICAN_CONTROL_SOCKET=str(base / "ctl"),
        )

        def cli(*flags, ok=True):
            result = subprocess.run(
                [args.barbican, "secure", "app.test", *flags, *config, "--json"],
                env=env,
                capture_output=True,
                timeout=10,
            )
            assert result.returncode == (0 if ok else 1), result.stderr
            if ok:
                return json.loads(result.stdout)

        def fetch(method, host="app.test", path="/"):
            with closing(HTTPConnection("127.0.0.1", port, timeout=4)) as client:
                client.request(method, path, headers={"Host": host})
                response = client.getresponse()
                return (
                    response.status,
                    response.read(),
                    response.getheader("X-Content-Type-Options"),
                )

        apply = ["--only", "methods", "--allow-methods"]
        undo = ["--undo", "methods"]
        cli("--only", "redirect", "--dry-run", ok=False)
        cli(*apply, "GET,HEAD", ok=False)
        for invalid in ("GET", "GET,HEAD,", "GET,head", "GET,HEAD|POST"):
            cli(*apply, invalid, "--dry-run", ok=False)
        assert cli(*apply, "GET,HEAD", "--dry-run")["action"] == "would_secure"
        assert not (base / "state").exists() and site.read_bytes() == original

        def verify():
            assert fetch("GET") == (200, b"app", "nosniff")
            assert fetch("HEAD") == (200, b"", "nosniff")
            assert fetch("POST")[::2] == (403, "nosniff")
            assert fetch("POST", "other.test") == (200, b"other", None)

        def verify_hide():
            for path in (
                "/.test-hidden",
                "/nested/.private/item",
                "/draft.bak",
                "/draft.SQL",
                "/saved~/part",
                "/.well-known/mock.bak",
            ):
                assert fetch("GET", path=path)[0] == 404, path
            for path in ("/.well-known/example.txt", "/manual.backup-notes", "/public"):
                assert fetch("GET", path=path)[0] == 200, path
            assert fetch("POST", path="/draft.bak")[0] == 404
            assert fetch("GET", "other.test", path="/draft.bak")[0] == 200

        with process([args.barbican, *config], port, base / "server.log", env):
            cli("--only", "headers", "--yes")
            headers_only = site.read_bytes()
            assert cli(*apply, "GET,HEAD", "--yes")["action"] == "secured"
            verify()
            assert cli(*apply, "HEAD,GET,GET", "--yes")["action"] == "unchanged"
            cli(*apply, "GET,HEAD,POST,PROPFIND", "--yes")
            assert fetch("POST") == (200, b"posted", "nosniff")
            assert fetch("PROPFIND") == (200, b"app", "nosniff")
            assert cli(*undo, "--yes")["action"] == "undone" and site.read_bytes() == headers_only
            cli(*apply, "GET,HEAD", "--yes")
            cli("--undo", "headers", "--yes")
            assert fetch("POST")[::2] == (403, None)
            assert cli(*undo, "--yes")["action"] == "undone" and site.read_bytes() == original
            cli(*apply, "GET,HEAD", "--yes")
            cli("--only", "headers", "--yes")
            verify()
            other_measures = site.read_bytes()
            assert (
                cli("--only", "hide", "--dry-run")["action"] == "would_secure"
                and site.read_bytes() == other_measures
            )
            assert cli("--only", "hide", "--yes")["action"] == "secured"
            verify_hide()
            assert cli(*apply, "GET,HEAD", "--yes")["action"] == "unchanged"
            assert cli("--only", "hide", "--yes")["action"] == "unchanged"
            assert (
                cli("--undo", "hide", "--yes")["action"] == "undone"
                and site.read_bytes() == other_measures
            )
            assert fetch("GET", path="/draft.bak")[0] == 200
            cli(*undo, "--yes")
            existing_tokens = site.read_bytes().replace(
                b"    listen ", b"    server_tokens off;\n    listen "
            )
            site.write_bytes(existing_tokens)
            cli("--only", "hide", "--yes")
            cli(*apply, "GET,HEAD", "--yes")
            assert site.read_bytes().count(b"server_tokens off;") == 1
            verify_hide()
            assert (
                cli("--only", "hide", "--yes")["action"]
                == cli(*apply, "GET,HEAD", "--yes")["action"]
                == "unchanged"
            )
            cli(*undo, "--yes")
            cli("--undo", "hide", "--yes")
            assert site.read_bytes() == existing_tokens
            cli("--only", "hide", "--yes")
            cli(*apply, "GET,HEAD", "--yes")
        check = subprocess.run([args.nginx, *config, "-t"], capture_output=True)
        assert check.returncode == 0, check.stderr
        with process([args.nginx, *config, "-g", "daemon off;"], port, base / "nginx.log"):
            verify()
            verify_hide()
        print(
            "Method and hide policies matched nginx, remained idempotent and supported independent undo."
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for tool in ("barbican", "nginx"):
        parser.add_argument("--" + tool, type=Path, required=True)
    run(parser.parse_args())

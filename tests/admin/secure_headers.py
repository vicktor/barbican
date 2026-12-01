"""Protect an existing managed site and undo only its header measure."""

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
        (http,) = ports(1)
        conf = base / "main.conf"
        conf.write_text(f"""events {{}} pid logs/daemon.pid; error_log stderr; http {{
            root "{base}/public"; add_header Referrer-Policy no-referrer always; access_log off;
            server {{ listen 127.0.0.1:{http}; server_name other.test; return 200 fallback; }}
            include sites-enabled/*.conf;
        }}""")
        site = base / "sites-available/app.test.conf"
        content = (
            f"server {{\n    listen 127.0.0.1:{http};\n    server_name app.test;\n"
            "    location /child { add_header X-Frame-Options DENY; return 200 child; }\n"
            "    location / {return 200 original;}\n}\n"
        ).encode()
        before = b"# operator \xff\n# barbican:begin site v1\n" + content + b"# barbican:end site\n"
        site.write_bytes(before)
        (base / "sites-enabled/app.test.conf").symlink_to("../sites-available/app.test.conf")
        state = base / "state"
        env = dict(
            os.environ, BARBICAN_STATE_DIR=str(state), BARBICAN_CONTROL_SOCKET=str(base / "ctl")
        )
        config = ["-p", str(base) + "/", "-c", conf]

        def secure(*args_, ok=True):
            result = subprocess.run(
                [args.barbican, "secure", "app.test", *args_, *config, "--json"],
                env=env,
                capture_output=True,
                timeout=10,
            )
            assert result.returncode == (0 if ok else 1), result.stderr
            if ok:
                return json.loads(result.stdout)

        def headers(host, path):
            with closing(HTTPConnection("127.0.0.1", http, timeout=4)) as client:
                client.request("GET", path, headers={"Host": host})
                reply = client.getresponse()
                assert reply.status == 200
                reply.read()
                return reply.headers

        def verify():
            root = headers("app.test", "/")
            child = headers("app.test", "/child")
            for h in (root, child):
                assert h.get_all("X-Content-Type-Options") == ["nosniff"]
                assert h.get("Content-Security-Policy-Report-Only") and not h.get(
                    "Content-Security-Policy"
                )
            assert root.get_all("Referrer-Policy") == ["no-referrer"] and root.get_all(
                "X-Frame-Options"
            ) == ["SAMEORIGIN"]
            assert child.get_all("X-Frame-Options") == ["DENY"] and child.get_all(
                "Referrer-Policy"
            ) == ["strict-origin-when-cross-origin"]
            assert headers("other.test", "/").get("X-Content-Type-Options") is None

        apply = ["--only", "headers"]
        undo = ["--undo", "headers"]
        preview = secure(*apply, "--dry-run")
        assert (
            preview["action"] == "would_secure"
            and "# barbican:begin secure headers v1" in preview["diff"]
        )
        secure(*apply, ok=False)
        assert not state.exists() and site.read_bytes() == before
        for damaged in (
            b"# barbican:begin secure headers v1\n",
            b"# barbican:begin secure headers v2\n",
        ):
            site.write_bytes(before.replace(content, content + damaged))
            secure(*undo, "--dry-run", ok=False)
        site.write_bytes(before)
        with process([args.barbican, *config], http, base / "server.log", env):
            result = secure(*apply, "--yes")
            assert result["action"] == "secured"
            assert (
                json.loads((state / "history" / result["id"] / "manifest.json").read_text())[
                    "version"
                ]
                == 1
            )
            verify()
            assert secure(*apply, "--yes")["action"] == "unchanged"
            # Preserve a subsequent unrelated edit to the application.
            site.write_bytes(site.read_bytes().replace(b"200 original", b"200 modified"))
            protected = site.read_bytes()
            assert (
                secure(*undo, "--dry-run")["action"] == "would_undo"
                and site.read_bytes() == protected
            )
            assert secure(*undo, "--yes")["action"] == "undone"
            assert site.read_bytes() == before.replace(b"200 original", b"200 modified")
            assert secure(*undo, "--yes")["action"] == "unchanged"
            assert headers("app.test", "/").get("X-Content-Type-Options") is None
            secure(*apply, "--yes")
        check = subprocess.run([args.nginx, *config, "-t"], capture_output=True)
        assert check.returncode == 0, check.stderr
        with process([args.nginx, *config, "-g", "daemon off;"], http, base / "nginx.log"):
            verify()
        print(
            "Security headers matched nginx, preserved custom and inherited fields, and undid only the feature's bytes."
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for tool in ("barbican", "nginx"):
        parser.add_argument("--" + tool, type=Path, required=True)
    run(parser.parse_args())

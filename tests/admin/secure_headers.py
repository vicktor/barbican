"""Protect an existing managed site and undo only its header measure."""

import argparse
from contextlib import closing
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from threading import Thread

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "acme"))
from certbot_webroot import ports, process


class RecoveringOrigin(BaseHTTPRequestHandler):
    def do_HEAD(self):
        self.server.probes += 1
        self.send_response(503 if self.server.probes == 1 else 200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *_):
        pass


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

        def secure(*args_, ok=True, target="app.test"):
            result = subprocess.run(
                [args.barbican, "secure", target, *args_, *config, "--json"],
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

        def verify_csp(enforced):
            for path in ("/", "/child"):
                observed = headers("app.test", path)
                field = "Content-Security-Policy"
                report = field + "-Report-Only"
                assert observed.get(report if enforced else field) is None
                policy, = observed.get_all(field if enforced else report)
                assert policy.endswith("; report-uri /csp-reports")
                assert observed.get_all("Cross-Origin-Opener-Policy") == ["same-origin"]
                assert observed.get_all("Cross-Origin-Resource-Policy") == ["same-origin"]
                assert observed.get_all("Cross-Origin-Embedder-Policy") == ["require-corp"]
            assert headers("other.test", "/").get("Cross-Origin-Opener-Policy") is None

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
        secure(*apply, "--csp-enforce", "--dry-run", ok=False)
        secure(*apply, "--csp-report-path", "//another.test/reports", "--dry-run", ok=False)
        assert site.read_bytes() == before
        csp_snapshots = []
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
            for enforce in (False, True):
                flags = ["--csp-enforce"] if enforce else ["--csp-report-path", "/csp-reports", "--cross-origin", "same-origin"]
                secure(*apply, *flags, "--yes")
                verify_csp(enforce)
                csp_snapshots.append((site.read_bytes(), enforce))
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
            assert secure(*undo, "--yes")["action"] == "undone"
            originals = {site: site.read_bytes()}
            for name in ("b.test", "disabled.test", "operator.test"):
                path = site.with_name(name + ".conf")
                data = originals[site].replace(b"app.test", name.encode())
                if name == "operator.test":
                    data = data.replace(b"# barbican:begin site v1\n", b"").replace(
                        b"# barbican:end site\n", b""
                    )
                path.write_bytes(data)
                originals[path] = data
                if name != "disabled.test":
                    (base / "sites-enabled" / path.name).symlink_to(
                        "../sites-available/" + path.name
                    )
            previous = set((state / "history").iterdir())
            last = site.with_name("disabled.test.conf")
            last.write_bytes(
                originals[last].replace(
                    b"location / {", b"# barbican:begin secure headers v2\nlocation / {"
                )
            )
            secure(*apply, "--yes", target="--all", ok=False)
            assert site.read_bytes() == originals[site]
            assert previous == set((state / "history").iterdir())
            last.write_bytes(originals[last])
            preview = secure(*apply, "--dry-run", target="--all")
            assert all(p.read_bytes() == data for p, data in originals.items())
            assert all(
                (p.name in preview["diff"]) == (p.name != "operator.test.conf") for p in originals
            )
            result = secure(*apply, "--yes", target="--all")
            assert set((state / "history").iterdir()) - previous == {
                state / "history" / result["id"]
            }
            assert secure(*apply, "--yes", target="--all")["action"] == "unchanged"
            verify()
            assert headers("b.test", "/").get("X-Content-Type-Options") == "nosniff"
            assert headers("operator.test", "/").get("X-Content-Type-Options") is None
            assert not (base / "sites-enabled" / last.name).exists()
            assert secure(*undo, "--yes", target="--all")["action"] == "undone"
            assert all(p.read_bytes() == data for p, data in originals.items())
            with HTTPServer(("127.0.0.1", 0), RecoveringOrigin) as origin:
                origin.probes = 0
                thread = Thread(target=origin.serve_forever, daemon=True)
                thread.start()
                backend = site.with_name("b.test.conf")
                proxy = f"proxy_pass http://127.0.0.1:{origin.server_port};".encode()
                proxy_file = originals[backend].replace(b"return 200 modified;", proxy)
                backend.write_bytes(proxy_file)
                previous = set((state / "history").iterdir())
                try:
                    secure(*apply, "--yes", target="--all", ok=False)
                    assert origin.probes == 2  # Failed candidate and healthy restored application.
                    [record] = set((state / "history").iterdir()) - previous
                    assert (
                        json.loads((record / "manifest.json").read_text())["status"]
                        == "rolled_back"
                    )
                    assert backend.read_bytes() == proxy_file
                    assert all(
                        p.read_bytes() == data for p, data in originals.items() if p != backend
                    )
                    assert headers("app.test", "/").get("X-Content-Type-Options") is None
                finally:
                    origin.shutdown()
                    thread.join(timeout=3)
                backend.write_bytes(originals[backend])
            secure(*apply, "--yes", target="--all")
        check = subprocess.run([args.nginx, *config, "-t"], capture_output=True)
        assert check.returncode == 0, check.stderr
        with process([args.nginx, *config, "-g", "daemon off;"], http, base / "nginx.log"):
            verify()
            assert headers("b.test", "/").get("X-Content-Type-Options") == "nosniff"
            assert headers("operator.test", "/").get("X-Content-Type-Options") is None
        with process([args.barbican, *config], http, base / "batch-undo.log", env):
            secure("--only", "methods", "--allow-methods", "GET,HEAD", "--yes", target="--all")
            prior = set((state / "history").iterdir())
            result = secure("--undo", "--yes", target="--all")
            assert set((state / "history").iterdir()) - prior == {state / "history" / result["id"]}
            assert all(p.read_bytes() == data for p, data in originals.items())
            assert not (base / "sites-enabled/disabled.test.conf").exists()
            assert secure("--undo", "--yes", target="--all")["action"] == "unchanged"
        for snapshot, enforce in csp_snapshots:
            site.write_bytes(snapshot)
            with process([args.nginx, *config, "-g", "daemon off;"], http, base / "csp.log"):
                verify_csp(enforce)
        print(
            "Security headers matched nginx, preserved custom and inherited fields, and undid only the feature's bytes."
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for tool in ("barbican", "nginx"):
        parser.add_argument("--" + tool, type=Path, required=True)
    run(parser.parse_args())

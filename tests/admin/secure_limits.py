"""Compare per-site admission limits, explicit login handling and undo with nginx."""
import argparse
import http.client
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "acme"))
from certbot_webroot import ports, process


def run(args):
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        base = Path(tmp).resolve()
        for folder in ("logs", "html", "sites-enabled", "sites-available"):
            (base / folder).mkdir(mode=0o755)
        (base / "html/login").write_bytes(b"form")
        (base / "html/index.html").write_bytes(b"home")
        port, = ports(1)
        config = base / "main.conf"
        config.write_text("events {} http { access_log off; root html; include sites-enabled/*.conf; }")
        site = base / "sites-available/app.test.conf"
        original = (f"# barbican:begin site v1\nserver {{ listen 127.0.0.1:{port}; server_name app.test;\n"
                    "location = /login { }\n}\n# barbican:end site\n").encode()
        site.write_bytes(original)
        (base / "sites-enabled/app.test.conf").symlink_to("../sites-available/app.test.conf")
        common = ["-p", str(base) + "/", "-c", config]
        env = dict(os.environ, BARBICAN_STATE_DIR=str(base / "state"), BARBICAN_CONTROL_SOCKET=str(base / "ctl"))

        def secure(*flags):
            p = subprocess.run([args.barbican, "secure", "app.test", *flags, *common, "--json"],
                               env=env, timeout=10, check=True, capture_output=True)
            return json.loads(p.stdout)

        def sample():
            statuses = []
            for path in ["/login"] * 4 + ["/"]:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
                conn.request("GET", path, headers={"Host": "app.test"})
                reply = conn.getresponse()
                statuses.append(reply.status)
                reply.read()
                conn.close()
            return statuses
        assert secure("--only", "limits", "--dry-run")["action"] == "would_secure"
        assert not (base / "state").exists() and site.read_bytes() == original
        with process([args.barbican, *common], port, base / "server.log", env):
            secure("--only", "limits", "--yes")
            managed = site.read_bytes()
            assert b"limit_conn bc_conn_app.test 32;" in managed
            assert secure("--only", "limits", "--yes")["action"] == "unchanged"
            live = sample()
            assert live == [200, 200, 200, 503, 200], live
            secure("--undo", "limits", "--yes")
            assert site.read_bytes() == original
            assert sample() == [200] * 5
        site.write_bytes(managed)
        with process([args.nginx, *common, "-g", "daemon off;"], port, base / "nginx.log"):
            assert sample() == live
        print("Barbican and nginx admitted three login requests, rejected the fourth and continued serving the site. Undo restored the original bytes.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for tool in ("barbican", "nginx"):
        parser.add_argument("--" + tool, required=True, type=Path)
    run(parser.parse_args())

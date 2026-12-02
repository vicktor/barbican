"""Verify offline privacy decisions against owned, harmless files on two loopback servers."""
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
        targets = [".env", ".git/config", ".htaccess", "test.sql", "test.bak", "file~", ".well-known/example.txt"]
        payload = b"barbican harmless test fixture\n"
        for path in ["index.html", *targets]:
            fixture = base / "html" / path
            fixture.parent.mkdir(exist_ok=True)
            fixture.write_bytes(payload)
        port, = ports(1)
        conf = base / "main.conf"
        common = ["-p", str(base) + "/", "-c", conf]
        conf.write_text("events {} http { access_log off; root html; include sites-enabled/*.conf; }")
        site = base / "sites-available/app.test.conf"
        original = (f"# barbican:begin site v1\nserver {{ listen 127.0.0.1:{port}; server_name app.test; }}\n"
                    "# barbican:end site\n").encode()
        site.write_bytes(original)
        (base / "sites-enabled/app.test.conf").symlink_to("../sites-available/app.test.conf")
        env = dict(os.environ, BARBICAN_STATE_DIR=str(base / "state"), BARBICAN_CONTROL_SOCKET=str(base / "ctl"))
        def cli(*flags):
            p = subprocess.run([args.barbican, *flags, *common, "--json"], env=env, capture_output=True, timeout=10)
            assert p.returncode == 0, p.stderr
            return json.loads(p.stdout)
        def guarded():
            return "private_path_guards" not in {f["rule"] for f in cli("audit", "app.test")["sites"][0]["findings"]}
        def verify_telemetry():
            fixture = base / "html/metrics"
            for visible in (False, True, False):
                if visible:
                    fixture.write_bytes(payload)
                else:
                    fixture.unlink(missing_ok=True)
                findings = cli("audit", "app.test")["sites"][0]["findings"]
                assert any(f["rule"] == "telemetry_access" for f in findings) == visible
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                c.request("GET", "/metrics", headers={"Host": "app.test"})
                reply = c.getresponse()
                assert reply.status == (200 if visible else 404)
                assert (reply.read() == payload) == visible
                c.close()
        def verify():
            for path in targets:
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                c.request("GET", "/" + path, headers={"Host": "app.test"})
                r = c.getresponse()
                expected = path.startswith(".well-known/")
                assert r.status == (200 if expected else 404) and (r.read() == payload) == expected
                c.close()
        assert not guarded()
        with process([args.barbican, *common], port, base/"daemon.log", env):
            cli("secure", "app.test", "--only", "hide", "--yes")
            assert guarded()
            verify()
            verify_telemetry()
            protected = site.read_bytes()
            cli("secure", "app.test", "--undo", "hide", "--yes")
            assert not guarded() and site.read_bytes() == original
        site.write_bytes(protected)
        with process([args.nginx, *common, "-g", "daemon off;"], port, base/"nginx.log"):
            verify()
            verify_telemetry()
        print("Offline guard decisions matched six blocked fixture files and the allowed .well-known file on both servers.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("nginx", "barbican"):
        parser.add_argument("--"+name, type=Path, required=True)
    run(parser.parse_args())

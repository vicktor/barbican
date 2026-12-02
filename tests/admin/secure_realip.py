"""Verify site-local CDN trust, range replacement and header spoof protection against nginx."""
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
        for folder in ("logs", "html", "sites-enabled", "sites-available", "state"):
            (base / folder).mkdir(mode=0o755)
        cache = base / "state/cloudflare/ips.json"
        cache.parent.mkdir(mode=0o700)
        conf = base / "main.conf"
        common = ["-p", str(base) + "/", "-c", conf]
        port, = ports(1)
        conf.write_text("events {} http { access_log off; root html; include sites-enabled/*.conf; }")
        site = base / "sites-available/app.test.conf"
        original = (f"# barbican:begin site v1\nserver {{ listen 127.0.0.1:{port}; server_name app.test;\n"
                    "location / { return 200 \"$remote_addr|$realip_remote_addr\"; } }\n# barbican:end site\n").encode()
        site.write_bytes(original)
        (base / "sites-enabled/app.test.conf").symlink_to("../sites-available/app.test.conf")
        (base / "sites-enabled/other.conf").write_bytes(original.replace(b"app.test;", b"other.test;"))
        env = dict(os.environ, BARBICAN_STATE_DIR=str(base / "state"), BARBICAN_CONTROL_SOCKET=str(base / "ctl"))
        def fixture(cidr):
            cache.write_text(json.dumps({"success": True, "result": {"ipv4_cidrs":[cidr], "ipv6_cidrs":["2001:db8::/32"]}}))
            cache.chmod(0o600)
        def secure(*flags, success=True):
            p = subprocess.run([args.barbican, "secure", "app.test", *flags, *common, "--json"],
                               env=env, capture_output=True, timeout=10)
            assert (p.returncode == 0) == success, p.stderr
            return json.loads(p.stdout) if success else None
        def peer(host):
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            c.request("GET", "/", headers={"Host": host, "CF-Connecting-IP":"198.51.100.10"})
            r = c.getresponse()
            assert r.status == 200
            value = r.read()
            c.close()
            return value
        trials = []
        with process([args.barbican, *common], port, base / "server.log", env):
            for cidr, expected in [("127.0.0.1/32", b"198.51.100.10|127.0.0.1"), ("192.0.2.0/24", b"127.0.0.1|127.0.0.1")]:
                fixture(cidr)
                assert secure("--only", "realip", "--dry-run")["action"] == "would_secure"
                secure("--only", "realip", "--yes")
                assert peer("app.test") == expected and peer("other.test") == b"127.0.0.1|127.0.0.1"
                assert secure("--only", "realip", "--yes")["action"] == "unchanged"
                trials.append((site.read_bytes(), expected))
            fixture("0.0.0.0/0")
            secure("--only", "realip", "--yes", success=False)
            assert site.read_bytes() == trials[-1][0]
            secure("--undo", "realip", "--yes")
            assert site.read_bytes() == original
        for data, expected in trials:
            site.write_bytes(data)
            with process([args.nginx, *common, "-g", "daemon off;"], port, base/"nginx.log"):
                assert peer("app.test") == expected and peer("other.test") == b"127.0.0.1|127.0.0.1"
        print("Trusted and untrusted CDN headers, cache replacement, site isolation and byte-exact undo matched nginx.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("nginx", "barbican"):
        parser.add_argument("--"+name, type=Path, required=True)
    run(parser.parse_args())

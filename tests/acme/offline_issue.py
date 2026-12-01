"""Issue through the real standalone HTTP-01 port while the installed daemon is stopped."""
import argparse
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile

from certbot_webroot import authority, ports, process


def closed(port):
    with socket.socket() as sock:
        assert sock.connect_ex(("127.0.0.1", port)) != 0, port


def exercise(args):
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        http, https = ports(2)
        (base / "html").mkdir()
        (base / "html/index.html").write_text("offline deployment")
        (base / "logs").mkdir()
        ctl, state, pid = base / "control.sock", base / "state", base / "barbican.pid"
        conf, host = base / "site.conf", "offline.example.test"
        conf.write_text(f"pid {pid}; events {{}} http {{ server {{ listen 127.0.0.1:{http}; server_name {host}; root html; }} }}")
        original = conf.read_bytes()
        common = ["-p", str(base) + "/", "-c", conf]
        with authority(base, args.pebble, args.challtestsrv, 80, https) as (ca, trust):
            cmd = [args.barbican, "cert", "issue", host, "--ca", ca, "--ca-bundle", trust, "--https-port", str(https),
                   "--socket", ctl, "--state-dir", state, "--json", *common]
            # A running daemon missing its control socket must never enter standalone mode.
            with process([args.barbican, *common], http, base / "running.log",
                         {k: v for k, v in os.environ.items() if k != "BARBICAN_CONTROL_SOCKET"}):
                result = subprocess.run(cmd, capture_output=True, timeout=10)
                assert result.returncode and conf.read_bytes() == original and not state.exists()
            with socket.socket() as blocked:
                blocked.bind(("127.0.0.1", https))
                blocked.listen()
                result = subprocess.run(cmd, capture_output=True, timeout=45)
                assert result.returncode and conf.read_bytes() == original and not ctl.exists(), result.stderr
            result = subprocess.run(cmd, capture_output=True, timeout=45)
            assert result.returncode == 0, result.stderr
            report = json.loads(result.stdout)["certificates"][0]
            assert report["action"] == "issued" and report["transaction"]
            assert not ctl.exists() and not pid.read_bytes().strip()
            for port in (80, http, https):
                closed(port)
            history = json.loads(subprocess.check_output([args.barbican, "history", "--state-dir", state, "--json"]))
            assert {r["status"] for r in history} == {"rolled_back", "committed"}, history
            with process([args.barbican, *common], https, base / "activated.log"):
                with socket.create_connection(("127.0.0.1", https), timeout=3) as raw:
                    with ssl._create_unverified_context().wrap_socket(raw, server_hostname=host) as peer:
                        installed = next((base / "managed-certificates").glob("*.fullchain.pem"))
                        leaf = installed.read_text().split("-----END CERTIFICATE-----")[0] + "-----END CERTIFICATE-----"
                        assert peer.getpeercert(binary_form=True) == ssl.PEM_cert_to_DER_cert(leaf)
            print("Offline HTTP-01 issuance, failed activation rollback, PID exclusion and subsequent TLS startup passed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("barbican", "pebble", "challtestsrv"):
        parser.add_argument("--" + name, type=Path, required=True)
    exercise(parser.parse_args())

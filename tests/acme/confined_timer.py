"""Renew a due certificate through the packaged timer and a confined live TLS daemon."""
import argparse
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import pwd
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from urllib.request import Request, urlopen
import uuid

from certbot_webroot import authority, ports

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "service"))
from systemd import UNITS, systemctl


def exercise(args):
    account = pwd.getpwnam("barbican")
    name = "bc-acme-" + uuid.uuid4().hex[:8]
    daemon, renew, timer = name + ".service", name + "-renew.service", name + "-renew.timer"
    http, tls = ports(2)
    domain = "confined.example.test"
    with tempfile.TemporaryDirectory(dir="/opt", prefix=name) as tmp:
        base = Path(tmp)
        base.chmod(0o755)
        exe = base / "barbican"
        shutil.copy2(args.barbican, exe)
        prefix, html, ca = base / "conf", base / "html", base / "ca"
        for path in (prefix, prefix/"sites-available", prefix/"sites-enabled", html, ca):
            path.mkdir(mode=0o755)
        (html / "index.html").write_bytes(b"timer fixture")
        site = prefix / "sites-available" / (domain + ".conf")
        site.write_text(f"server {{ listen 127.0.0.1:{http}; server_name {domain}; root {html}; }}\n")
        (prefix / "sites-enabled" / site.name).symlink_to(Path("../sites-available") / site.name)
        main = prefix / "barbican.conf"
        main.write_text(f"""barbican_sandbox on;
pid /run/{name}/barbican.pid;
error_log stderr notice;
events {{}}
http {{ access_log /var/log/{name}/access.log combined; include sites-enabled/*.conf; }}""")
        site.chmod(0o644)
        main.chmod(0o644)
        for path in [prefix, site.parent, site]:
            os.chown(path, account.pw_uid, account.pw_gid)

        def unit(source, target):
            text = (UNITS / source).read_text().replace("/usr/local/bin/barbican", str(exe))
            text = text.replace("/etc/barbican", str(prefix)).replace("%S/barbican/", f"%S/{name}/")
            text = text.replace("/run/barbican", f"/run/{name}").replace("/var/log/barbican", f"/var/log/{name}")
            for setting in ("StateDirectory", "RuntimeDirectory", "LogsDirectory"):
                text = text.replace(setting + "=barbican\n", setting + "=" + name + "\n")
            text = text.replace("barbican.service", daemon).replace("barbican-renew.service", renew)
            # Both units join Pebble's loopback-only network namespace.
            text = text.replace("[Service]\n", f"[Service]\nNetworkNamespacePath=/proc/{os.getpid()}/ns/net\n")
            if target == timer:
                text = text.replace("OnCalendar=*-*-* 00,12:00:00", "OnActiveSec=1s\nAccuracySec=1s")
                text = text.replace("RandomizedDelaySec=1h", "RandomizedDelaySec=0").replace("Persistent=true", "Persistent=false")
            path = Path("/run/systemd/system") / target
            path.write_text(text)
            return path

        def command(*op):
            env = dict(os.environ, BARBICAN_CONTROL_SOCKET=f"/run/{name}/control.sock",
                       BARBICAN_STATE_DIR=f"/var/lib/{name}/state")
            if op[0] == "cert":
                # DynamicUser state is mounted for units declaring the same StateDirectory.
                # Bootstrap with the serving UID and the same state and network as the timer.
                cmd = ["systemd-run", "--quiet", "--wait", "--pipe", "--collect",
                       "-p", "DynamicUser=yes", "-p", "User=barbican", "-p", f"StateDirectory={name}",
                       "-p", f"LogsDirectory={name}", "-p", "StateDirectoryMode=0700",
                       "-p", f"NetworkNamespacePath=/proc/{os.getpid()}/ns/net",
                       "-p", f"ReadWritePaths={prefix} /run/{name}",
                       "--setenv=BARBICAN_STATE_DIR=" + env["BARBICAN_STATE_DIR"],
                       "--setenv=BARBICAN_CONTROL_SOCKET=" + env["BARBICAN_CONTROL_SOCKET"],
                       exe, *op, "--json", "-p", prefix, "-c", main]
                result = subprocess.run(cmd, capture_output=True, timeout=60)
            else:
                result = subprocess.run([exe, *op, "--json"], env=env, user=account.pw_uid,
                                        group=account.pw_gid, extra_groups=[], capture_output=True, timeout=8)
            assert result.returncode == 0, (op[0:2], result.stderr)
            return json.loads(result.stdout)

        def served():
            with socket.create_connection(("127.0.0.1", tls), timeout=3) as raw:
                with ssl._create_unverified_context().wrap_socket(raw, server_hostname=domain) as conn:
                    leaf = conn.getpeercert(binary_form=True)
                    conn.sendall(f"GET / HTTP/1.1\r\nHost: {domain}\r\nConnection: close\r\n\r\n".encode())
                    with conn.makefile("rb") as stream:
                        assert stream.read().endswith(b"timer fixture")
                    return leaf

        with authority(ca, args.pebble, args.challtestsrv, http, tls) as (directory, trust):
            trust.chmod(0o644)
            files = [unit("barbican.service", daemon), unit("barbican-renew.service", renew),
                     unit("barbican-renew.timer", timer)]
            try:
                systemctl("daemon-reload")
                systemctl("start", daemon)
                result = command("cert", "issue", domain, "--ca", directory, "--ca-bundle", trust, "--https-port", str(tls))
                assert result["certificates"][0]["action"] == "issued"
                before = served()
                initial = command("control", "status")
                assert not initial["auto_renew"]
                path = prefix / "managed-certificates" / (domain + ".fullchain.pem")
                management = json.loads((ca/"pebble.json").read_text())["pebble"]["managementListenAddress"]
                now = datetime.now(timezone.utc)
                window = {"start": (now-timedelta(minutes=2)).isoformat(), "end": (now-timedelta(minutes=1)).isoformat()}
                body = {"Certificate": path.read_text(), "ARIResponse": json.dumps({"suggestedWindow": window})}
                req = Request(f"https://{management}/set-renewal-info/", data=json.dumps(body).encode(),
                              headers={"Content-Type": "application/json"})
                with urlopen(req, context=ssl.create_default_context(cafile=str(trust)), timeout=5) as response:
                    assert response.status == 200
                systemctl("start", timer)
                deadline = time.monotonic() + 60
                while time.monotonic() < deadline:
                    if systemctl("is-failed", renew, check=False) == "failed":
                        raise AssertionError("renewal service failed")
                    if systemctl("show", "-p", "ExecMainExitTimestampMonotonic", "--value", renew) not in ("", "0"):
                        break
                    time.sleep(.25)
                else:
                    raise TimeoutError("timer did not complete renewal")
                assert systemctl("show", "-p", "Result", "--value", renew) == "success"
                after = served()
                leaf = path.read_text().split("-----END CERTIFICATE-----", 1)[0] + "-----END CERTIFICATE-----"
                assert after != before and after == ssl.PEM_cert_to_DER_cert(leaf)
                final = command("control", "status")
                assert final["instance"] == initial["instance"] and final["generation"] > initial["generation"]
                assert systemctl("show", "-p", "NRestarts", "--value", daemon) == "0"
                print("The packaged timer renewed the Pebble leaf; the same confined daemon served the replacement over TLS.")
            except BaseException:
                subprocess.run(["journalctl", "--no-pager", "-n", "60", "-u", daemon, "-u", renew], check=False)
                raise
            finally:
                systemctl("stop", timer, renew, daemon, check=False)
                systemctl("clean", "--what=logs,state", daemon, check=False)
                for path in files:
                    path.unlink()
                systemctl("daemon-reload")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for tool in ("barbican", "pebble", "challtestsrv"):
        parser.add_argument("--" + tool, required=True, type=Path)
    exercise(parser.parse_args())

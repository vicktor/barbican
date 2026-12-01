"""Exercise the Linux static sandbox in disposable directories as an ordinary user."""
import argparse
from http.client import HTTPConnection, HTTPSConnection
import os
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "compat"))
from tls_http import keypair


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def eventually(check, process):
    for _ in range(150):
        if process.poll() is not None:
            raise AssertionError(f"daemon exited with {process.returncode}")
        try:
            if check():
                return
        except (ConnectionError, FileNotFoundError):
            pass
        time.sleep(0.04)
    raise AssertionError(f"timed out waiting for {check}")


def request(address, path, cert=None):
    if cert:
        client = HTTPSConnection("127.0.0.1", address, context=ssl.create_default_context(cafile=str(cert)), timeout=2)
    else:
        client = HTTPConnection("127.0.0.1", address, timeout=2)
    try:
        client.request("GET", path, headers={"Authorization": "Basic dGVzdDp0ZXN0"})
        res = client.getresponse()
        return res.status, res.read()
    finally:
        client.close()


def run(binary, prefix, reference, unavailable):
    with tempfile.TemporaryDirectory(dir=prefix) as tmp:
        base = Path(tmp)
        for directory in ("conf", "logs", "run", "public", "private", "other"):
            (base / directory).mkdir(mode=0o700)
        conf = base / "conf/main.conf"
        fragment = base / "conf/location.conf"
        document = base / "public/index.html"
        document.write_bytes(b"sandbox fixture\n")
        accounts = base / "private/users"
        accounts.write_bytes(b"# empty test account database\n")
        cert, key = keypair(base / "private", "leaf")
        http, https = port(), port()
        while http == https:
            https = port()
        common = f'''
pid {base}/run/daemon.pid;
error_log {base}/logs/error.log info;
events {{}}
http {{ root {base}/public; access_log {base}/logs/access.log combined;
server {{ listen 127.0.0.1:{http}; listen 127.0.0.1:{https} ssl;
ssl_certificate {cert}; ssl_certificate_key {key};
location = /private {{ auth_basic sandbox; auth_basic_user_file {accounts}; }}
include location.conf;
}} }}
'''
        fragment.write_text("location = /revision { return 200 first; }")
        conf.write_text(common)
        args = [binary, "-p", str(base) + "/", "-c", str(conf), "-g",
                "daemon off;" if reference else "barbican_sandbox on;"]
        env = dict(os.environ, TZ="Asia/Kathmandu")
        check = subprocess.run([*args, "-t"], capture_output=True, env=env)
        if unavailable:
            assert check.returncode and b"Landlock" in check.stderr, check.stderr
            start = subprocess.run(args, timeout=5, capture_output=True, env=env)
            assert start.returncode and b"Landlock" in start.stderr, start.stderr
            assert not (base / "run/daemon.pid").exists()
            print("Unavailable Landlock: both -t and startup refused, no PID published.")
            return
        assert check.returncode == 0, check.stderr
        log = base / "logs/access.log"
        err = base / "logs/error.log"
        with (base / "stderr").open("w+") as stderr, subprocess.Popen(args, stderr=stderr, env=env) as daemon:
            try:
                eventually(lambda: request(http, "/revision") == (200, b"first"), daemon)
                assert request(https, "/index.html", cert) == (200, document.read_bytes())
                assert request(http, "/private")[0] == 401
                if not reference:
                    parent = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines() if ":" in line)
                    for status in Path(f"/proc/{daemon.pid}/task").glob("*/status"):
                        fields = dict(line.split(":", 1) for line in status.read_text().splitlines() if ":" in line)
                        assert int(fields["Seccomp"]) == 2 and int(fields["NoNewPrivs"]) == 1
                        assert int(fields["Seccomp_filters"]) > int(parent["Seccomp_filters"])
                rotated = log.with_suffix(".old")
                log.rename(rotated)
                daemon.send_signal(signal.SIGUSR1)
                eventually(lambda: log.exists(), daemon)
                assert request(http, "/index.html") == (200, document.read_bytes())
                eventually(lambda: b"GET /index.html" in log.read_bytes(), daemon)
                assert b" +0545]" in log.read_bytes()
                if not reference:
                    # An ordinary writable directory at the old name has a different inode.
                    authorized = base / "authorized-logs"
                    log.parent.rename(authorized)
                    log.parent.mkdir(mode=0o700)
                    daemon.send_signal(signal.SIGUSR1)
                    eventually(lambda: b"Permission denied" in (authorized / "error.log").read_bytes(), daemon)
                    assert request(http, "/index.html?retained") == (200, document.read_bytes())
                    eventually(lambda: b"?retained" in (authorized / "access.log").read_bytes(), daemon)
                    assert not list(log.parent.iterdir())
                    log.parent.rmdir()
                    authorized.rename(log.parent)
                fresh = fragment.with_suffix(".new")
                fresh.write_text("location = /revision { return 200 second; }")
                fresh.replace(fragment)
                daemon.send_signal(signal.SIGHUP)
                eventually(lambda: request(http, "/revision") == (200, b"second"), daemon)
                # Replacing a separately granted file leaves its contents and ordinary mode identical.
                replacement = base / "private/replacement"
                replacement.write_bytes(accounts.read_bytes())
                original = accounts.with_suffix(".original")
                accounts.rename(original)
                replacement.replace(accounts)
                assert request(http, "/private")[0] == (401 if reference else 500)
                original.replace(accounts)
                assert request(http, "/private")[0] == 401
                if not reference:
                    conf.write_text(common.replace(f"root {base}/public", f"root {base}/other"))
                    daemon.send_signal(signal.SIGHUP)
                    eventually(lambda: b"requires a restart" in err.read_bytes(), daemon)
                    assert request(http, "/index.html") == (200, document.read_bytes())
                daemon.send_signal(signal.SIGQUIT)
                assert daemon.wait(timeout=5) == 0
            except BaseException:
                stderr.flush()
                stderr.seek(0)
                print(stderr.read(), err.read_text() if err.exists() else "", file=sys.stderr)
                raise
            finally:
                if daemon.poll() is None:
                    daemon.kill()
                    daemon.wait()
        assert not (base / "run/daemon.pid").exists()
        print(f"{Path(binary).name}: HTTP, TLS, reopen, atomic include reload, credential replacement and quit passed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--barbican", required=True)
    parser.add_argument("--nginx")
    parser.add_argument("--unavailable", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as prefix:
        if args.nginx:
            run(args.nginx, prefix, True, False)
        run(args.barbican, prefix, False, args.unavailable)

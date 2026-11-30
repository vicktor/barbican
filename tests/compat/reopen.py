"""Rotate file logs while the same HTTP/1 connection stays open on both servers."""
from http.client import HTTPConnection
from pathlib import Path
import socket
import subprocess
import tempfile
import time


def contains(path, token):
    return path.exists() and token in path.read_bytes()


def wait_until(predicate):
    deadline = time.monotonic() + 4
    while not predicate():
        if time.monotonic() >= deadline:
            raise AssertionError("timed out waiting for PID or access-log transition")
        time.sleep(.01)


def exercise(binary, name, prefix, port, pidfile, globals_, running):
    args = [binary, "-p", str(prefix) + "/", "-c", "conf/nginx.conf"]
    if globals_:
        args += ["-g", globals_]
    # Keep nginx's master and worker, with the master in the foreground.
    start = list(args)
    if name == "nginx":
        if globals_:
            start[-1] += " daemon off;"
        else:
            start += ["-g", "daemon off;"]

    def cli(*flags):
        return subprocess.run([*args, *flags], capture_output=True, timeout=5)

    assert cli("-t").returncode == 0
    assert cli("-t", "-s", "reopen").returncode == 0
    assert pidfile.read_bytes() == b""
    if name == "barbican":
        # Beyond the PID limits on Darwin and Linux. A restart can reclaim it.
        pidfile.write_bytes(b"2147483647\n")
        assert cli("-s", "reopen").returncode != 0
    logs = prefix / "logs"
    live, backup = logs / "site.log", logs / "site.log.1"
    extra_dir = prefix / "extra"
    second = extra_dir / "copy.log"
    detached = prefix / "detached"
    old_copy = detached / "copy.log"
    with running(start, port, name) as process:
        pid = f"{process.pid}\n".encode()
        assert pidfile.read_bytes() == pid
        assert cli("-t").returncode == 0 and pidfile.read_bytes() == pid
        if name == "barbican":
            # A copied PID must never authorize signalling the live server.
            copy = prefix / "run/copied.pid"
            copy.write_bytes(pid)
            copied_conf = prefix / "conf/copied.conf"
            copied_conf.write_text(f"pid {copy}; events {{}} http {{ server {{ listen 127.0.0.1:{port}; root html; }} }}")
            result = subprocess.run([binary, "-p", str(prefix), "-c", str(copied_conf), "-s", "reopen"],
                                    capture_output=True, timeout=5)
            assert result.returncode != 0 and b"lock" in result.stderr, result.stderr
        conn = HTTPConnection("127.0.0.1", port, timeout=3)
        try:
            conn.connect()
            original = conn.sock
            if pidfile.parent == prefix / "html":
                conn.request("GET", "/" + pidfile.name)
                response = conn.getresponse()
                assert response.status == 200 and response.read() == pid

            def request(marker):
                conn.request("GET", "/?marker=" + marker)
                result = conn.getresponse()
                assert result.status == 200 and result.read() == b"rotation fixture"
                assert conn.sock is original
                return f'"GET /?marker={marker} HTTP/1.1"'.encode()

            def signal():
                result = cli("-s", "reopen")
                assert result.returncode == 0, (name, result.stderr)
                assert process.poll() is None and pidfile.read_bytes() == pid

            def barrier(paths):
                def switched():
                    token = request("probe")
                    return all(contains(p, token) for p in paths)
                wait_until(switched)

            token = request("before")
            wait_until(lambda: all(contains(p, token) for p in (live, second)))
            live.rename(backup)
            extra_dir.rename(detached)
            token = request("renamed")
            wait_until(lambda: all(contains(p, token) for p in (backup, old_copy)))
            assert not live.exists()
            # One destination can reopen, the other parent is temporarily missing.
            signal()
            barrier([live])
            archived = backup.read_bytes()
            token = request("partial")
            wait_until(lambda: all(contains(p, token) for p in (live, old_copy)))
            assert backup.read_bytes() == archived and not second.exists()

            extra_dir.mkdir()
            second.write_bytes(b"existing entry\n")
            signal()
            barrier([second])
            old_second = old_copy.read_bytes()
            token = request("after")
            wait_until(lambda: all(contains(p, token) for p in (live, second)))
            assert backup.read_bytes() == archived and old_copy.read_bytes() == old_second
            assert second.read_bytes().startswith(b"existing entry\n")
            assert not contains(backup, token) and not contains(old_copy, token)
            # Make the final request durable before checking for duplicate entries.
            assert all(p.read_bytes().count(token) == 1 for p in (live, second))
        finally:
            conn.close()
    assert not pidfile.exists()
    assert cli("-s", "reopen").returncode != 0
    for p in (live, backup, second, old_copy):
        p.unlink()
    detached.rmdir()


def compare(nginx, barbican, running):
    with tempfile.TemporaryDirectory(prefix="barbican-reopen-") as tmp:
        prefix = Path(tmp)
        for directory in ("html", "conf", "logs", "run", "extra"):
            (prefix / directory).mkdir()
        (prefix / "html/index.html").write_bytes(b"rotation fixture")
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        base = f"""
events {{}}
http {{
    access_log logs/site.log combined;
    access_log extra/copy.log;
    server {{ listen 127.0.0.1:{port}; root html; }}
}}
"""
        absolute = prefix / "html/absolute.pid"
        for directive, globals_, pidfile in [
            ("", "", prefix / "logs/nginx.pid"),
            ("pid run/site.pid;", "", prefix / "run/site.pid"),
            ("", f'pid "{absolute}";', absolute),
        ]:
            (prefix / "conf/nginx.conf").write_text(directive + base)
            for binary, name in [(nginx, "nginx"), (barbican, "barbican")]:
                exercise(binary, name, prefix, port, pidfile, globals_, running)
    print("Matched PID publication, cleanup and two-log rotation with nginx in 3 configurations; "
          "kept the same connection across partial reopen and recovery.")

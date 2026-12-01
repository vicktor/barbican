"""Compare listen backlog parsing, reload and Linux's effective accept queue."""
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile

from reload import fetch, wait_for_root


def compare(nginx, barbican, running):
    with tempfile.TemporaryDirectory(prefix="barbican-backlog-") as tmp:
        prefix = Path(tmp)
        (prefix / "logs").mkdir()
        for root in ("first", "second", "third"):
            (prefix / root).mkdir()
            (prefix / root / "index.html").write_bytes(root.encode())
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        config = prefix / "site.conf"

        def write(root, options, extra=None):
            def server(name, flags):
                return f"server {{ listen 127.0.0.1:{port} {flags}; server_name {name}; root {root}; }}"
            servers = server("one", options)
            if extra is not None:
                servers += server("two", extra)
            config.write_text(f"events {{}} http {{ {servers} }}")

        for binary, name in [(nginx, "nginx"), (barbican, "barbican")]:
            args = [binary, "-p", str(prefix) + "/", "-c", "site.conf"]
            for opts, extra, valid in [
                    ("backlog=7", "default_server", True), ("", "backlog=9 sndbuf=32k", True),
                    ("backlog=7", "sndbuf=32k", False), ("backlog=7", "backlog=8", False),
                    ("backlog=", None, False), ("backlog=0", None, False),
                    ("backlog=-1", None, False), ("backlog=+2", None, False),
                    ("backlog=2k", None, False)]:
                write("first", opts, extra)
                check = subprocess.run(args + ["-t"], capture_output=True, timeout=5)
                assert (check.returncode == 0) == valid, (name, opts, extra, check.stderr)
            write("first", "backlog=2 backlog=7")
            start = args + (["-g", "daemon off;"] if name == "nginx" else [])
            with running(start, port, name) as process:
                for root, flags, limit in [("first", "", 7), ("second", "backlog=23", 23), ("third", "", 511)]:
                    if root != "first":
                        write(root, flags)
                        process.send_signal(signal.SIGHUP)
                        wait_for_root(port, root.encode(), name)
                    else:
                        assert fetch(port) == root.encode()
                    if sys.platform.startswith("linux"):
                        table = subprocess.check_output(["ss", "-H", "-ltn", f"sport = :{port}"], text=True)
                        row, = table.splitlines()
                        maximum = int(Path("/proc/sys/net/core/somaxconn").read_text())
                        assert int(row.split()[2]) == min(limit, maximum), (name, limit, row)
        print("Matched listen backlog syntax and two live reloads against nginx." +
              (" Verified Linux accept queue limits with ss." if sys.platform.startswith("linux") else ""))

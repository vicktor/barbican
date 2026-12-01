"""Stop and restart the same primary to observe passive upstream failure windows."""
import argparse
from contextlib import ExitStack, closing
from http.client import HTTPConnection
from pathlib import Path
import socket
import subprocess
import tempfile
import time

from static_http import running
from upstream_http import origin


def exercise(binary, name):
    with ExitStack() as stack:
        base = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="barbican-upstream-failures-")))
        (base / "html").mkdir()
        (base / "logs").mkdir()
        (base / "html/index.html").write_bytes(b"ready")
        standby = origin(stack, "B")
        with socket.socket() as frontend, socket.socket() as primary:
            frontend.bind(("127.0.0.1", 0))
            primary.bind(("127.0.0.1", 0))
            port = frontend.getsockname()[1]
            peer_port = primary.getsockname()[1]
        groups = ""
        locations = ""
        for pool, failures in [("once", 1), ("twice", 2), ("always", 0), ("single", 1)]:
            backup = "" if pool == "single" else f"server 127.0.0.1:{standby.server_port} backup;"
            groups += f"upstream {pool} {{ server 127.0.0.1:{peer_port} max_fails={failures} fail_timeout=2s; {backup} }}\n"
            locations += f"location /{pool} {{ proxy_pass http://{pool}; }}\n"
        for option, valid in [
            ("fail_timeout=1h30m", True), ("fail_timeout=5", True),
            ("fail_timeout=0", True), ("fail_timeout=1s2m", False),
            ("fail_timeout=5ms", False), ("fail_timeout=99999999999999999999y", False),
            ("max_fails=-1", False), ("max_fails=9223372036854775808", False),
        ]:
            (base / "probe.conf").write_text(
                f"events {{}} http {{ upstream app {{ server 127.0.0.1:{peer_port} {option}; }} "
                f"server {{ listen 127.0.0.1:{port}; root html; }} }}")
            result = subprocess.run([binary, "-t", "-p", str(base) + "/", "-c", "probe.conf"],
                                    capture_output=True, timeout=5)
            assert (result.returncode == 0) == valid, (name, option, result.stderr)
        (base / "site.conf").write_text(f"events {{}} http {{ {groups} server {{ listen 127.0.0.1:{port}; root html; {locations} }} }}")
        args = [binary, "-p", str(base) + "/", "-c", "site.conf"]
        if name == "nginx":
            args += ["-g", "daemon off;"]
        stack.enter_context(running(args, port, name))
        client = stack.enter_context(closing(HTTPConnection("127.0.0.1", port, timeout=4)))

        def get(pool):
            client.request("GET", "/" + pool)
            response = client.getresponse()
            body = response.read()
            return body.decode() if response.status == 200 else response.status

        def check(expected):
            actual = [get(pool) for pool in ["once", "twice", "always", "single"]]
            assert actual == expected, (name, actual, expected)

        check(["B", "B", "B", 502])
        with ExitStack() as started:
            origin(started, "A", peer_port)
            check(["B", "A", "A", "A"])
        check(["B", "B", "B", 502])
        origin(stack, "A", peer_port)
        check(["B", "B", "A", "A"])
        began = time.monotonic()
        while (peer := get("twice")) != "A":
            assert peer == "B", (name, peer)
            assert time.monotonic() - began < 4.5, "primary did not recover"
            time.sleep(0.05)
        elapsed = time.monotonic() - began
        assert elapsed >= 1.5, (name, elapsed)
        check(["A"] * 4)
        print(f"{name}: verified thresholds 0, 1 and 2, single-peer recovery and timed readmission ({elapsed:.2f}s).")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", type=Path, required=True)
    parser.add_argument("--barbican", type=Path)
    args = parser.parse_args()
    exercise(args.nginx, "nginx")
    if args.barbican:
        exercise(args.barbican, "barbican")

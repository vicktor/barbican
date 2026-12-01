"""Measure the request attempt budget across primary and backup peers."""
import argparse
from contextlib import ExitStack, closing
from http.client import HTTPConnection
from pathlib import Path
import socket
import tempfile

from static_http import running
from upstream_http import origin


def exercise(binary, name):
    with ExitStack() as stack:
        base = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="barbican-upstream-tries-")))
        (base / "html").mkdir()
        (base / "logs").mkdir()
        (base / "html/index.html").write_bytes(b"ready")
        live = origin(stack, "live")
        refused = []
        with ExitStack() as ports:
            for _ in range(2):
                sock = ports.enter_context(socket.socket())
                sock.bind(("127.0.0.1", 0))
                refused.append(sock.getsockname()[1])
            frontend = ports.enter_context(socket.socket())
            frontend.bind(("127.0.0.1", 0))
            port = frontend.getsockname()[1]

        groups, servers, checks = [], [], []
        for host, server_setting, inherited in [("first.test", "", 1), ("second.test", "proxy_next_upstream_tries 2;", 2)]:
            locations = []
            for location_limit in [None, 0, 1, 2, 3]:
                for position in [1, 2, 3]:
                    group = f"g{len(groups)}"
                    failed = "".join(f"server 127.0.0.1:{p}; " for p in refused[:position-1])
                    standby = " backup" if position > 1 else ""
                    groups.append(f"upstream {group} {{ {failed}server 127.0.0.1:{live.server_port}{standby}; }}")
                    local = "" if location_limit is None else f"proxy_next_upstream_tries {location_limit};"
                    locations.append(f"location = /{group} {{ {local} proxy_pass http://{group}; }}")
                    limit = inherited if location_limit is None else location_limit
                    checks.append((host, group, 200 if limit == 0 or position <= limit else 502))
            servers.append(f"server {{ listen 127.0.0.1:{port}; server_name {host}; root html; "
                           f"{server_setting} {' '.join(locations)} }}")
        (base / "site.conf").write_text(f"events {{}} http {{ proxy_next_upstream_tries 1; "
                                        f"{' '.join(groups)} {' '.join(servers)} }}")
        args = [binary, "-p", str(base) + "/", "-c", "site.conf"]
        if name == "nginx":
            args += ["-g", "daemon off;"]
        stack.enter_context(running(args, port, name))
        client = stack.enter_context(closing(HTTPConnection("127.0.0.1", port, timeout=4)))
        for host, group, expected in checks:
            client.request("GET", "/" + group, headers={"Host": host})
            response = client.getresponse()
            body = response.read()
            assert response.status == expected, (name, host, group, expected, response.status)
            if expected == 200:
                assert body == b"live", (name, group, body)
        print(f"{name}: verified {len(checks)} attempt limits with the responding peer first, second or third.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", type=Path, required=True)
    parser.add_argument("--barbican", type=Path)
    args = parser.parse_args()
    exercise(args.nginx, "nginx")
    if args.barbican:
        exercise(args.barbican, "barbican")

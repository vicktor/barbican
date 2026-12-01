"""Compare the exact backend for each key with both daemons using the same peer ports."""
import argparse
from contextlib import ExitStack, closing
from http.client import HTTPConnection
from pathlib import Path
import socket
import tempfile

from static_http import running
from upstream_http import origin


def sample(binary, name, base, port):
    args = [binary, "-p", str(base) + "/", "-c", "site.conf"]
    if name == "nginx":
        args += ["-g", "daemon off;"]
    with running(args, port, name), closing(HTTPConnection("127.0.0.1", port, timeout=4)) as client:
        def get(group, key):
            client.request("GET", f"/{group}/item?Tenant={key}&tenant=ignored",
                           headers={"Host": "Frontend.test", "X-Class": "green"})
            response = client.getresponse()
            body = response.read()
            assert response.status == 200 and body in (b"A", b"B", b"C"), (group, response.status, body)
            return body

        keys = [f"user-{i}" for i in range(64)]
        result = {}
        for group in ["plain", "ring", "expanded", "down", "ring_down", "mapped", "mapped_ring", "geo_key"]:
            result[group] = [get(group, key) for key in keys]
            assert result[group] == [get(group, key) for key in reversed(keys)][::-1]
            expected = {b"A", b"B", b"C"} if group == "expanded" else {b"A", b"B"}
            assert set(result[group]) == ({b"B", b"C"} if group in ["down", "ring_down"] else expected)
        assert result["mapped"] == result["plain"]
        assert result["geo_key"] == result["plain"]
        assert result["mapped_ring"] == result["ring"]
        assert all(old == new or new == b"C" for old, new in zip(result["ring"], result["expanded"]))
        for group in ["empty", "empty_ring"]:
            result[group] = [get(group, "") for _ in range(8)]
            assert set(result[group]) == {b"A", b"B"}
        return result


def compare(nginx, barbican):
    with ExitStack() as stack:
        base = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="barbican-upstream-hash-")))
        (base / "html").mkdir()
        (base / "logs").mkdir()
        (base / "html/index.html").write_bytes(b"ready")
        peers = [origin(stack, label) for label in "ABC"]
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        declarations = 'map $http_x_class $placement { green "${http_x_class}:$host"; default unknown; }\n'
        declarations += "geo $network_class { 127.0.0.0/8 green; }\n"
        locations = ""
        for group in ["plain", "empty", "empty_ring", "ring", "expanded", "down", "ring_down", "mapped", "mapped_ring", "geo_key"]:
            key = '$http_absent' if group.startswith("empty") else '${http_x_class}:$host/$arg_tenant'
            if group.startswith("mapped"):
                key = '${placement}/$arg_tenant'
            if group == "geo_key":
                key = '${network_class}:$host/$arg_tenant'
            method = " consistent" if group in ["ring", "expanded", "empty_ring", "ring_down", "mapped_ring"] else ""
            servers = ""
            members = peers if group in ["expanded", "down", "ring_down"] else peers[:2]
            for i, (peer, weight) in enumerate(zip(members, [1, 2, 1])):
                down = " down" if group in ["down", "ring_down"] and i == 0 else ""
                servers += f"server 127.0.0.1:{peer.server_port} weight={weight}{down};"
            declarations += f'upstream {group} {{ hash "{key}"{method}; {servers} }}\n'
            locations += f"location /{group}/ {{ proxy_pass http://{group}; }}\n"
        (base / "site.conf").write_text(f"events {{}} http {{ {declarations} server {{ listen 127.0.0.1:{port}; root html; {locations} }} }}")
        reference = sample(nginx, "nginx", base, port)
        if barbican:
            actual = sample(barbican, "barbican", base, port)
            assert actual == reference, {k: (actual[k], v) for k, v in reference.items() if actual[k] != v}
        moved = sum(a != b for a,b in zip(reference["ring"], reference["expanded"]))
        print(f"Verified 1040 selections per daemon; adding the third consistent-hash peer moved {moved}/64 keys to it.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", type=Path, required=True)
    parser.add_argument("--barbican", type=Path)
    args = parser.parse_args()
    compare(args.nginx, args.barbican)

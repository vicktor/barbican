"""Select hosts within each listening socket and replace the socket set on HUP."""
from contextlib import ExitStack, closing
from http.client import HTTPConnection
from pathlib import Path
import signal
import socket
import tempfile

from reload import fetch, until
from shutdown import BODY, closed_listener, download


def compare(nginx, barbican, running):
    with tempfile.TemporaryDirectory(prefix="barbican-endpoints-") as tmp:
        base = Path(tmp)
        (base / "logs").mkdir()
        for root in ("a", "b", "shared", "new"):
            (base / root / "dir").mkdir(parents=True)
            (base / root / "index.html").write_bytes(root.encode())
        (base / "a/download").write_bytes(BODY)
        with ExitStack() as stack:
            ports = []
            for _ in range(4):
                sock = stack.enter_context(socket.socket())
                sock.bind(("127.0.0.1", 0))
                ports.append(sock.getsockname()[1])
        a, b, c, d = ports
        config = base / "site.conf"

        def server(bindings, host, root):
            listen = " ".join(f"listen 127.0.0.1:{binding};" for binding in bindings)
            return f"server {{ {listen} server_name {host}; root {root}; }}"

        def write(servers):
            config.write_text("error_log stderr notice; events {} http {" + "".join(servers) + "}")

        for name, binary in (("nginx", nginx), ("barbican", barbican)):
            write([server([a, b], "shared", "shared"),
                   server([f"{a} default_server sndbuf=32k"], "local a-only", "a"),
                   server([f"{b} default_server"], "local b-only", "b")])
            args = [binary, "-p", str(base) + "/", "-c", "site.conf"]
            if name == "nginx":
                args += ["-g", "daemon off;"]
            output = base / "process.log"
            with running(args, a, name, output) as proc:
                for port, default, foreign in ((a, b"a", "b-only"), (b, b"b", "a-only")):
                    client = HTTPConnection("127.0.0.1", port, timeout=3)
                    try:
                        client.connect()
                        peer = client.sock
                        for host, expected in (("unknown", default), ("shared", b"shared"),
                                               ("local", default), (foreign, default)):
                            client.request("GET", "/", headers={"Host": host})
                            reply = client.getresponse()
                            assert reply.status == 200 and reply.read() == expected
                            assert client.sock is peer
                        client.request("GET", "/dir", headers={"Host": "local"})
                        reply = client.getresponse()
                        assert reply.status == 301 and reply.getheader("Location") == f"http://local:{port}/dir/"
                        reply.read()
                    finally:
                        client.close()
                with socket.socket() as occupied:
                    occupied.bind(("127.0.0.1", d))
                    occupied.listen()
                    write([server([b, c, d], "new", "new")])
                    proc.send_signal(signal.SIGHUP)
                    marker = b"still could not bind" if name == "nginx" else b"reload failed"
                    until(lambda: marker in output.read_bytes(), "missing bind failure")
                    assert fetch(a) == b"a" and fetch(b) == b"b"
                    closed_listener(c)
                sock, response = download(a)
                with sock, closing(response):
                    proc.send_signal(signal.SIGHUP)
                    until(lambda: fetch(b) == b"new", "retained socket did not switch generation")
                    assert fetch(c) == fetch(d) == b"new"
                    assert response.read() == BODY[1:]
                closed_listener(a)
                assert int((base / "logs/nginx.pid").read_text()) == proc.pid
    print("Matched port-scoped Host, redirects, multi-socket reload, bind rollback and active download against nginx.")

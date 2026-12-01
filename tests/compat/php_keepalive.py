"""Count actual upstream sockets while each frontend executes fresh PHP requests."""
from contextlib import contextmanager
from http.client import HTTPConnection
import select
import socket
import socketserver
import subprocess
import threading

from tls_http import running


@contextmanager
def relay(address, pool, unix):
    state = threading.Condition()
    counts = [0, 0]  # accepted, closed

    class Forward(socketserver.BaseRequestHandler):
        def handle(self):
            with state:
                counts[0] += 1
            try:
                with socket.socket(socket.AF_UNIX) as backend:
                    backend.connect(str(pool))
                    peers = {self.request: backend, backend: self.request}
                    while True:
                        readable, _, _ = select.select(list(peers), [], [], 5)
                        if not readable:
                            raise TimeoutError("FastCGI relay stalled")
                        for src in readable:
                            data = src.recv(65536)
                            if not data:
                                return
                            peers[src].sendall(data)
            finally:
                with state:
                    counts[1] += 1
                    state.notify_all()

    factory = socketserver.ThreadingUnixStreamServer if unix else socketserver.ThreadingTCPServer
    with factory(address, Forward) as server:
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .025})
        thread.start()
        try:
            yield counts, state
        finally:
            server.shutdown()
            thread.join()


def exercise(args, base, html, listen, tcp, pool_socket):
    (html / "counter.php").write_text(
        "<?php echo $_SERVER['QUERY_STRING'].'|'.file_get_contents('php://input');")
    config_dir = base / "keepalive-conf"
    config_dir.mkdir()
    config = config_dir / "keepalive.conf"
    for unix in (True, False):
        address = str(base / "relay.sock") if unix else ("127.0.0.1", tcp)
        endpoint = "unix:" + address if unix else f"127.0.0.1:{tcp}"
        with relay(address, pool_socket, unix) as (counts, condition):
            config.write_text(f"""events {{}} http {{ fastcgi_keep_conn on;
                upstream app {{ server {endpoint}; keepalive 1; keepalive_requests 2; keepalive_timeout 250ms; }}
                upstream other {{ server {endpoint}; keepalive 1; keepalive_timeout 250ms; }}
                server {{ listen 127.0.0.1:{listen}; root {html};
                    fastcgi_param SCRIPT_FILENAME $request_filename;
                    fastcgi_param QUERY_STRING $query_string;
                    fastcgi_param REQUEST_METHOD $request_method;
                    fastcgi_param CONTENT_LENGTH $content_length;
                    fastcgi_param CONTENT_TYPE $content_type;
                    location = /counter.php {{ fastcgi_pass app; }}
                    location = /another.php {{ fastcgi_pass app; }}
                    location = /off.php {{ fastcgi_keep_conn off; fastcgi_pass app; }}
                    location = /other.php {{ fastcgi_pass other; }}
                    location = /literal.php {{ fastcgi_pass {endpoint}; }}
                }} }}""")
            for script in ("another.php", "off.php", "literal.php", "other.php"):
                (html / script).write_bytes((html / "counter.php").read_bytes())
            for binary in (args.nginx, args.barbican):
                cmd = [binary, "-p", str(base) + "/", "-c", config]
                if unix and args.sandbox_unix and binary == args.barbican:
                    cmd += ["-g", "barbican_sandbox on;"]
                subprocess.run([*cmd, "-t"], check=True, capture_output=True)
                with running(cmd + (["-g", "daemon off;"] if binary == args.nginx else []), listen):
                    conn = HTTPConnection("127.0.0.1", listen, timeout=4)
                    try:
                        initial = counts[0]
                        def check(path, n, opened):
                            body = f"payload-{n}"
                            conn.request("POST", f"/{path}.php?x={n}", body,
                                         headers={"Content-Type": "application/octet-stream"})
                            response = conn.getresponse()
                            assert (response.status, response.read()) == (200, f"x={n}|{body}".encode())
                            assert counts[0] == initial + opened, (binary, path, n, counts, initial)
                        check("counter", 1, 1)
                        check("another", 2, 1)
                        check("counter", 3, 2)
                        with condition:
                            assert condition.wait_for(lambda: counts[1] == initial + 2, timeout=3), counts
                        check("counter", 4, 3)
                        check("off", 5, 3)
                        check("off", 6, 4)
                        check("literal", 7, 5)
                        check("literal", 8, 6)
                        check("other", 9, 7)
                        check("counter", 10, 8)
                        check("other", 11, 8)
                    finally:
                        conn.close()
                with condition:
                    assert condition.wait_for(lambda: counts[1] == counts[0], timeout=3)
        print(f"FastCGI keepalive over {'Unix' if unix else 'TCP'}: reuse, rotation, idle expiry and fresh sockets matched nginx.")

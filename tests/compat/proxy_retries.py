"""Observe the method, body and order at both origins for native nginx retry policies."""
import argparse
from contextlib import ExitStack, closing
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import socket
import tempfile
import threading

from static_http import running


class Peer(BaseHTTPRequestHandler):
    def handle_request(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.server.records.append((self.server.label, self.command, body))
        action = self.headers["X-Test-Origin"] if self.server.label == "A" else "200"
        if action == "disconnect":
            return
        if action == "invalid":
            self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: four\r\n\r\n")
            return
        gated = action == "gated-503"
        status = 503 if gated else int(action)
        self.send_response(status)
        self.send_header("Content-Length", "1")
        self.send_header("X-Peer", self.server.label)
        self.end_headers()
        if self.server.label == "B" and self.headers["X-Test-Origin"] == "gated-503":
            self.server.gate.set()
        if gated:
            self.wfile.flush()
            if not self.server.gate.wait(3):
                self.server.records.append(("body wait expired", self.command, body))
            return
        if self.command != "HEAD":
            self.wfile.write(self.server.label.encode())

    do_GET = do_POST = do_PATCH = do_PUT = do_LOCK = do_HEAD = handle_request

    def log_message(self, *_):
        pass


def origins(stack, handler, labels):
    records = []
    gate = threading.Event()
    ports = []
    for label in labels:
        server = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), handler))
        server.label, server.records, server.gate = label, records, gate
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
        thread.start()
        stack.callback(thread.join)
        stack.callback(server.shutdown)
        ports.append(server.server_port)
    return ports, records


def exercise(binary, name):
    with ExitStack() as stack:
        base = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="barbican-proxy-retries-")))
        (base / "html").mkdir()
        (base / "logs").mkdir()
        (base / "html/index.html").write_bytes(b"ready")
        ports, records = origins(stack, Peer, "AB")
        with socket.socket() as frontend:
            frontend.bind(("127.0.0.1", 0))
            port = frontend.getsockname()[1]
        cases = []
        for status in (403, 404, 429, 500, 502, 503, 504):
            cases.extend([("GET", str(status), "", "A", status),
                          ("GET", str(status), f"proxy_next_upstream http_{status};", "AB", 200)])
        for method in ["GET", "HEAD", "PUT", "POST", "PATCH", "LOCK"]:
            replay = method in ("GET", "HEAD", "PUT")
            cases.extend([(method, "disconnect", "", "AB" if replay else "A", 200 if replay else 502),
                          (method, "503", "proxy_next_upstream http_503;", "AB" if replay else "A",
                           200 if replay else 503),
                          (method, "503", "proxy_next_upstream non_idempotent http_503;", "AB", 200)])
        cases.extend([("GET", "gated-503", "proxy_next_upstream http_503;", "AB", 200),
                      ("GET", "500", "proxy_next_upstream_tries 1; proxy_next_upstream http_500;", "A", 500),
                      ("GET", "503", "proxy_next_upstream off http_503;", "A", 503),
                      ("GET", "disconnect", "proxy_next_upstream off;", "A", 502),
                      ("GET", "invalid", "proxy_next_upstream invalid_header;", "AB", 200),
                      ("GET", "invalid", "proxy_next_upstream error;", "A", 502),
                      ("POST", "disconnect", "proxy_next_upstream error non_idempotent;", "AB", 200),
                      ("GET", "502", "proxy_next_upstream http_502; proxy_next_upstream http_503;", "AB", 200),
                      ("GET", "502", "proxy_next_upstream http_503;", "A", 502)])
        groups, locations = [], []
        for i, (_, _, policy, _, _) in enumerate(cases):
            groups.append(f"upstream g{i} {{ server 127.0.0.1:{ports[0]}; server 127.0.0.1:{ports[1]} backup; }}")
            locations.append(f"location = /{i} {{ {policy} proxy_pass http://g{i}; }}")
        (base / "site.conf").write_text(f"events {{}} http {{ {' '.join(groups)} server {{ root html; "
                                        f"listen 127.0.0.1:{port}; {' '.join(locations)} }} }}")
        args = [binary, "-p", str(base) + "/", "-c", "site.conf"]
        if name == "nginx":
            args += ["-g", "daemon off;"]
        stack.enter_context(running(args, port, name))
        conn = stack.enter_context(closing(HTTPConnection("127.0.0.1", port, timeout=4)))
        for i, (method, action, policy, seen, status) in enumerate(cases):
            records.clear()
            payload = b"\x00request\xff" if method in ("POST", "PATCH", "PUT", "LOCK") else b""
            conn.request(method, f"/{i}", body=payload or None, headers={"X-Test-Origin": action})
            response = conn.getresponse()
            body = response.read()
            assert (records, response.status) == ([(p, method, payload) for p in seen], status), (
                name, method, action, policy, records, response.status)
            if action.isdigit() or seen.endswith("B"):
                assert response.getheader("X-Peer") == seen[-1]
                assert body == (b"" if method == "HEAD" else seen[-1].encode())
        # 403/404 are eligible for retry without quarantine. Other selected
        # statuses mark the failed primary unavailable for the next request.
        for index, status in enumerate([403, 404, 429, 500, 502, 503, 504]):
            records.clear()
            conn.request("GET", f"/{index * 2 + 1}", headers={"X-Test-Origin": "200"})
            response = conn.getresponse()
            expected = "A" if status in (403, 404) else "B"
            assert response.status == 200 and response.read() == expected.encode()
            assert records == [(expected, "GET", b"")]
        print(f"{name}: verified {len(cases)} retry decisions, origin requests and response bodies.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", type=Path, required=True)
    parser.add_argument("--barbican", type=Path)
    args = parser.parse_args()
    exercise(args.nginx, "nginx")
    if args.barbican:
        exercise(args.barbican, "barbican")

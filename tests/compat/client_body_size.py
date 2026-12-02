"""Compare inherited request body ceilings and permanent returns with nginx."""
import argparse
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "acme"))
from certbot_webroot import ports, process


class Echo(BaseHTTPRequestHandler):
    def do_POST(self):
        data = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.observed.append((self.path, data))
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_):
        pass


def run(args):
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp, ThreadingHTTPServer(("127.0.0.1", 0), Echo) as upstream:
        upstream.observed = []
        worker = threading.Thread(target=upstream.serve_forever)
        worker.start()
        try:
            base = Path(tmp).resolve()
            for folder in ("logs", "html"):
                (base / folder).mkdir()
            (base / "html/index.html").write_bytes(b"hello")
            port, tls = ports(2)
            cert, key = base / "site.pem", base / "site.key"
            subprocess.run(["openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1",
                            "-subj", "/CN=first.test", "-addext", "subjectAltName=DNS:first.test",
                            "-keyout", key, "-out", cert], check=True, capture_output=True)
            conf = base / "main.conf"
            common = ["-p", str(base)+"/", "-c", conf]
            endpoint = f"127.0.0.1:{upstream.server_port}"
            src = f"""events {{}} http {{ root html; access_log off; client_max_body_size 12;
              server {{ listen 127.0.0.1:{port}; server_name first.test; client_max_body_size 8;
                location / {{ proxy_pass http://{endpoint}; }}
                location /small {{ client_max_body_size 4; proxy_pass http://{endpoint}; }}
                location /wide {{ client_max_body_size 16; proxy_pass http://{endpoint}; }}
                location = /fast {{ client_max_body_size 2; return 200 fast; }} }}
              server {{ listen 127.0.0.1:{tls} ssl; http2 on; server_name first.test;
                ssl_certificate "{cert}"; ssl_certificate_key "{key}";
                location /small {{ client_max_body_size 4; proxy_pass http://{endpoint}; }} }}
              server {{ listen 127.0.0.1:{port}; server_name second.test; location / {{ proxy_pass http://{endpoint}; }} }}
              server {{ listen 127.0.0.1:{port}; server_name redirect.test; return 301 https://first.test$request_uri; }}
            }}"""
            trials = [(name, path, size, expected) for name, path, limit in
                      [("first.test", "/", 8), ("first.test", "/small", 4), ("first.test", "/wide", 16),
                       ("second.test", "/", 12)]
                      for size, expected in [(limit, 200), (limit+1, 413)]]
            trials += [("first.test", "/fast", 3, 413), ("redirect.test", "/", 20, 301)]
            conf.write_text(src)
            check = subprocess.run([args.barbican, *common, "-t"], capture_output=True)
            assert check.returncode == 0, check.stderr
            results = []
            for server, extra in [(args.nginx, ["-g", "daemon off;"]), (args.barbican, [])]:
                seen = []
                upstream.observed.clear()
                with process([server,*common,*extra], port, base/"daemon.log", dict(os.environ)):
                    for name, path, size, expected in trials:
                        c = HTTPConnection("127.0.0.1", port, timeout=3)
                        data = bytes(range(size))
                        c.request("POST", path, body=data, headers={"Host":name})
                        r = c.getresponse()
                        assert r.status == expected, (server, name, path, size, r.status, expected)
                        payload = r.read()
                        c.close()
                        if expected == 200:
                            assert payload == data
                            seen.append((path, data))
                    for size, expected in [(4,200), (5,413)]:
                        data = bytes(range(size))
                        r = subprocess.run(["curl", "-q", "--noproxy", "*", "--http2", "--cacert", cert,
                                            "--resolve", f"first.test:{tls}:127.0.0.1",
                                            "-H", "Content-Length:", "--data-binary", "@-", "--max-time", "5",
                                            "-sS", "-w", "|%{http_version} %{http_code}", f"https://first.test:{tls}/small"],
                                           input=data, capture_output=True, check=True)
                        body, metadata = r.stdout.rsplit(b"|",1)
                        assert metadata == f"2 {expected}".encode(), (server, metadata)
                        if expected == 200:
                            assert body == data
                            seen.append(("/small", data))
                    assert upstream.observed == seen
                results.append(seen)
            assert results[0] == results[1]
            for bad in ["0","2m","-1","1mb"]:
                conf.write_text(src.replace("client_max_body_size 12;", f"client_max_body_size {bad};"))
                rejected = subprocess.run([args.barbican,*common,"-t"], capture_output=True)
                assert rejected.returncode and b"client_max_body_size" in rejected.stderr and b"1m" in rejected.stderr
            print(f"{len(trials)+2} HTTP/1 and HTTP/2 request body limit cases per server matched, including upstream body bytes.")
        finally:
            upstream.shutdown()
            worker.join()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("nginx", "barbican"):
        parser.add_argument("--"+name, type=Path, required=True)
    run(parser.parse_args())

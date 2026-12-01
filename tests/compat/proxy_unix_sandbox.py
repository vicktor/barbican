"""Compare a Unix HTTP origin before, during and after a live socket replacement."""
import argparse
from contextlib import contextmanager, closing
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from socketserver import UnixStreamServer
import subprocess
import tempfile
import threading
import time

from php_fpm import port
from tls_http import running


@contextmanager
def origin(path, marker):
    hits = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            data = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            hits.append(self.path)
            body = b"|".join((marker, self.command.encode(), self.path.encode(),
                              self.headers["Host"].encode(), data))
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_POST = do_GET

        def log_message(self, *_):
            pass

    with UnixStreamServer(str(path), Handler) as server:
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            yield hits
        finally:
            server.shutdown()
            thread.join()


def request(listen, method="GET", data=None):
    with closing(HTTPConnection("127.0.0.1", listen, timeout=6)) as client:
        client.request(method, "/app/item?q=42", data)
        response = client.getresponse()
        return response.status, response.read()


def exercise(args):
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="bc-unix-proxy-") as tmp:
        base = Path(tmp).resolve()
        listen = port()
        for directory in ("conf", "logs", "html", "spool"):
            (base / directory).mkdir(mode=0o700)
        conf = base / "conf/site.conf"
        active, other, saved = (base / name for name in ("active.sock", "other.sock", "saved.sock"))
        conf.write_text(f"""events {{}} http {{ proxy_temp_path spool;
            server {{ listen 127.0.0.1:{listen}; root html;
                location /app/ {{ proxy_pass http://unix:{active}:/backend/; }} }} }}""")
        expected = []
        with origin(active, b"original"), origin(other, b"replacement") as replacements:
            for binary in (args.nginx, args.barbican):
                confined = binary == args.barbican and args.sandbox
                cmd = [binary, "-p", str(base) + "/", "-c", conf]
                if confined:
                    cmd += ["-g", "barbican_sandbox on;"]
                subprocess.run([*cmd, "-t"], check=True, capture_output=True)
                with running(cmd + (["-g", "daemon off;"] if binary == args.nginx else []), listen):
                    replies = [request(listen), request(listen, "POST", b"\x00\xff")]
                    if binary == args.nginx:
                        expected = replies
                        assert replies == [(200, b"original|GET|/backend/item?q=42|localhost|"),
                                           (200, b"original|POST|/backend/item?q=42|localhost|\x00\xff")], replies
                    else:
                        assert replies == expected, replies

                    active.rename(saved)
                    other.rename(active)
                    try:
                        before = len(replacements)
                        status, body = request(listen)
                        if confined:
                            assert status == 502 and len(replacements) == before, (status, body)
                            log = base / "logs/error.log"
                            offset = log.stat().st_size
                            subprocess.run([*cmd, "-s", "reload"], check=True, capture_output=True, timeout=6)
                            deadline = time.monotonic() + 6
                            while b"changing sandbox permissions requires a restart" not in log.read_bytes()[offset:]:
                                assert time.monotonic() < deadline, "missing reload refusal"
                                time.sleep(.025)
                            assert request(listen)[0] == 502 and len(replacements) == before
                        else:
                            assert (status, body) == (200, b"replacement|GET|/backend/item?q=42|localhost|")
                            assert len(replacements) == before + 1
                    finally:
                        active.rename(other)
                        saved.rename(active)
                    assert request(listen) == expected[0]
        print("Unix proxy GET, binary POST and socket restoration matched nginx.")
        if args.sandbox:
            print("nginx reached the replacement. Confined Barbican returned 502 before and after reload; "
                  "the replacement received zero requests from Barbican.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", type=Path, required=True)
    parser.add_argument("--barbican", type=Path, required=True)
    parser.add_argument("--sandbox", action="store_true")
    exercise(parser.parse_args())

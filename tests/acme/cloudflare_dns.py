"""Run the Cloudflare provider against a local HTTPS API double and actual Pebble DNS-01 validation."""
import argparse
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
import threading
from urllib.parse import parse_qs, urlsplit
from urllib.request import Request, urlopen

from certbot_webroot import authority, ports
from native_lifecycle import openssl

ZONE = "01010101010101010101010101010101"
OWNER = "_acme-challenge.wild.example.test"
DIGEST = "only-used-on-loopback"
PATH = f"/client/v4/zones/{ZONE}/dns_records"


def exercise(args):
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        base = Path(tmp)
        http, tls, management = ports(3)
        directory, _ = stack.enter_context(authority(base, args.pebble, args.challtestsrv, http, tls,
                                                    dns_management=management))
        baseline = {"id": "0"*32, "name": OWNER, "type": "TXT", "content": "existing-operator-txt", "comment": "unmanaged"}
        records = {baseline["id"]: baseline}
        written, deleted, recovered, lookups = [], [], [], []
        errors = []

        def dns(action, **fields):
            req = Request(f"http://127.0.0.1:{management}/{action}",
                          data=json.dumps({"host": OWNER + ".", **fields}).encode())
            with urlopen(req, timeout=5) as response:
                assert response.status == 200

        dns("set-txt", value=baseline["content"])
        class Api(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def dispatch(self):
                parts = urlsplit(self.path)
                if parts.path == "/dns-query":
                    assert not self.headers.get("Authorization")
                    assert parse_qs(parts.query) == {"name": [OWNER], "type": ["TXT"]}
                    # The first response simulates a recursive cache that has not updated.
                    rows = [] if not lookups else [{"type": 16, "name": OWNER + ".", "data": json.dumps(r["content"])}
                                                   for r in records.values()]
                    lookups.append(True)
                    return 200, {"Status": 0, "Answer": rows}
                assert self.headers["Authorization"] == "Bearer " + DIGEST
                assert parts.path == PATH or parts.path.startswith(PATH + "/")
                if self.command == "POST":
                    assert parts.path == PATH
                    record = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                    assert record["type"] == "TXT" and record["name"] == OWNER and record["ttl"] == 60
                    assert record["comment"].startswith("barbican-acme-")
                    tag = f"{len(written)+1:032x}"
                    record["id"] = tag
                    records[tag] = record
                    written.append(tag)
                    dns("set-txt", value=record["content"])
                    if len(written) == 1:
                        # Commit succeeded, but the caller never received the response.
                        self.close_connection = True
                        return None, None
                    result = record
                elif parts.query:
                    assert self.command == "GET" and parts.path == PATH
                    query = parse_qs(parts.query)
                    assert query["name.exact"] == [OWNER] and query["type"] == ["TXT"]
                    result = [r for r in records.values() if r["comment"] == query["comment.exact"][0]]
                    recovered.append(True)
                else:
                    tag = parts.path.rsplit("/", 1)[-1]
                    assert tag in written and tag != baseline["id"]
                    if self.command == "DELETE":
                        assert records.pop(tag)
                        deleted.append(tag)
                        dns("clear-txt")
                        for row in records.values():
                            dns("set-txt", value=row["content"])
                        result = {"id": tag}
                    else:
                        assert self.command == "GET"
                        result = records[tag]
                return 200, {"success": True, "result": result}

            def handle_request(self):
                try:
                    code, response = self.dispatch()
                except Exception as error:
                    errors.append(type(error).__name__)
                    code, response = 500, {"success": False}
                if code is None:
                    return
                body = json.dumps(response).encode()
                self.send_response(code)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            do_GET = do_POST = do_DELETE = handle_request

        server = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), Api))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(base / "pebble.pem", base / "pebble.key")
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        stack.callback(thread.join)
        stack.callback(server.shutdown)
        cred = base / "credentials"
        cred.write_text("dns_cloudflare_api_token = " + DIGEST)
        cred.chmod(0o600)
        env = dict(os.environ, BARBICAN_DNS_TEST_STATE=str(base), BARBICAN_DNS_TEST_CA=directory,
                   BARBICAN_DNS_TEST_ORIGIN=f"https://127.0.0.1:{server.server_port}")
        result = subprocess.run([args.test_binary, "--ignored", "--exact", "cloudflare::tests::offline_cloudflare_lifecycle"],
                                env=env, capture_output=True, timeout=60)
        assert not errors and result.returncode == 0 and b"1 passed" in result.stdout, (errors, result.stdout, result.stderr)
        assert len(written) == 2 and written == deleted and recovered and len(lookups) > 2
        assert records == {baseline["id"]: baseline}
        sans = openssl("x509", "-in", base / "cloudflare-chain.pem", "-noout", "-ext", "subjectAltName")
        assert b"DNS:*.wild.example.test" in sans and b"DNS:wild.example.test" in sans
        assert DIGEST.encode() not in result.stderr + result.stdout
        print("Cloudflare API double and Pebble verified wildcard issuance, lost-POST recovery, propagation and preservation of a sibling TXT.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("test-binary", "pebble", "challtestsrv"):
        parser.add_argument("--" + option, required=True, type=Path)
    exercise(parser.parse_args())

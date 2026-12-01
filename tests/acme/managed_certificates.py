"""Migrate a real Certbot lineage, renew it natively and inspect the certificate served over TLS."""
import argparse
from contextlib import ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
import socket
import ssl
import stat
import subprocess
import tempfile

from certbot_webroot import authority, ports, process


def snapshot(base):
    result = {}
    for folder in ("live", "archive", "renewal", "accounts"):
        for path in sorted((base / folder).rglob("*")):
            meta = path.lstat()
            result[str(path.relative_to(base))] = (
                stat.S_IMODE(meta.st_mode),
                os.readlink(path) if path.is_symlink() else
                sha256(path.read_bytes()).digest() if path.is_file() else None)
    return result


def exercise(args):
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="bc-m-") as tmp, ExitStack() as stack:
        base = Path(tmp)
        port, https_port, second_tls = ports(3)
        html = base / "html"
        html.mkdir()
        (html / "index.html").write_bytes(b"healthy")
        (base / "logs").mkdir()
        domain, second = "import.example.test", "native.example.test"
        config = base / "site.conf"
        original = (f"events {{}} http {{\n    server {{\n        listen 127.0.0.1:{port};\n"
                    f"        server_name {domain}; root html;\n    }}\n"
                    f"    server {{ listen 127.0.0.1:{port}; server_name {second}; root html; }}\n}}\n").encode()
        config.write_bytes(b"# retained \xff\n" + original)
        ctl = base / "ctl.sock"
        common = ["-p", base, "-c", config]
        stack.enter_context(process([args.barbican, *common], port, base/"daemon.log",
                                    dict(os.environ, BARBICAN_CONTROL_SOCKET=str(ctl))))
        directory, trust = stack.enter_context(authority(base, args.pebble, args.challtestsrv,port,https_port))
        source = base / "certbot"
        env = dict(os.environ, REQUESTS_CA_BUNDLE=str(trust), NO_PROXY="127.0.0.1,localhost",
                   no_proxy="127.0.0.1,localhost")
        subprocess.run([args.certbot, "certonly", "--webroot", "-w", html, "--non-interactive", "--server", directory,
                        "--agree-tos", "--register-unsafely-without-email", "--config-dir", source, "--work-dir", base/"work",
                        "--logs-dir", base/"certbot-logs", "-d", domain], capture_output=True, check=True, timeout=60, env=env)
        saved = snapshot(source)
        state=base/"state"
        def command(*op, success=True):
            result=subprocess.run([args.barbican,"cert",*op,*common,"--state-dir",state,"--socket",ctl,"--json"],
                                  capture_output=True,timeout=90)
            assert (result.returncode==0)==success,(op,result.stderr.decode(errors="replace")[-2000:])
            return json.loads(result.stdout)["certificates"] if success else None
        def peer(name, port):
            with socket.create_connection(("127.0.0.1",port),timeout=4) as raw:
                with ssl._create_unverified_context().wrap_socket(raw,server_hostname=name) as conn:
                    cert=conn.getpeercert(binary_form=True)
                    conn.sendall(f"GET / HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n".encode())
                    data=b""
                    while chunk:=conn.recv(1024): data+=chunk
                    assert b" 200 " in data and data.endswith(b"healthy")
                    return cert
        imp=["import","--from-certbot",source,"--ca-bundle",trust,"--https-port",str(https_port)]
        assert command(*imp,"--dry-run")[0]["config_diff"]
        assert not state.exists() and not (base/"managed-certificates").exists()
        # A concurrent TLS listener prevents activation. The transaction must
        # restore the original config, verify HTTP and keep the peer online.
        original_config=config.read_bytes()
        with socket.socket() as occupied:
            occupied.bind(("127.0.0.1",https_port))
            occupied.listen()
            command(*imp,success=False)
        assert config.read_bytes()==original_config
        assert not list((base/"managed-certificates").iterdir())
        history=subprocess.check_output([args.barbican,"history","--state-dir",state,"--json"])
        assert [x["status"] for x in json.loads(history)]==["rolled_back"]
        imported=command(*imp)[0]
        assert imported["transaction"] and imported["action"]=="imported"
        if args.nginx:
            subprocess.run([args.nginx,"-t","-p",str(base)+"/","-c",config],check=True,capture_output=True)
        original_leaf=ssl.PEM_cert_to_DER_cert((source/"live"/domain/"cert.pem").read_text())
        assert peer(domain,https_port)==original_leaf
        assert command(*imp)[0]["action"]=="unchanged"
        assert command("renew",domain,"--force")[0]["action"]=="renewed"
        assert peer(domain,https_port)!=original_leaf
        assert command(*imp)[0]["action"]=="unchanged"
        assert snapshot(source)==saved and config.read_bytes().startswith(b"# retained \xff\n")
        issue=["issue",second,"--ca",directory,"--ca-bundle",trust,"--https-port",str(second_tls)]
        assert command(*issue,"--dry-run")[0]["action"]=="would_issue"
        assert command(*issue)[0]["action"]=="issued"
        first=peer(second,second_tls)
        assert command(*issue)[0]["action"]=="unchanged"
        assert command("renew",second,"--force")[0]["action"]=="renewed"
        assert peer(second,second_tls)!=first
        assert command("revoke",second,"--reason","superseded")[0]["action"]=="revoked"
        assert command("revoke",second)[0]["action"]=="unchanged"
        assert command("renew",second,"--force")[0]["action"]=="unchanged"
        for name in (domain,second):
            dest=base/"managed-certificates"
            assert stat.S_IMODE((dest/f"{name}.key.pem").stat().st_mode)==0o600
            assert stat.S_IMODE((dest/f"{name}.json").stat().st_mode)==0o600
        print("Real Certbot lineage imported and renewed natively. Both deployed SNI leaves, source preservation, issue, revocation and idempotence verified.")


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    for option in ("barbican","certbot","pebble","challtestsrv"):
        parser.add_argument("--"+option,type=Path,required=True)
    parser.add_argument("--nginx",type=Path)
    exercise(parser.parse_args())

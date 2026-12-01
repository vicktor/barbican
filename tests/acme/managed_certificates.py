"""Migrate a real Certbot lineage, renew it natively and inspect the certificate served over TLS."""
import argparse
from datetime import datetime, timezone
from urllib.request import Request, urlopen
import time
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
        available = base / "sites-available"
        enabled = base / "sites-enabled"
        available.mkdir()
        enabled.mkdir()
        site = available / f"{second}.conf"
        site.write_text(f"server {{ listen 127.0.0.1:{port}; server_name {second}; root html; }}\n")
        link = enabled / site.name
        target = Path("..") / available.name / site.name
        link.symlink_to(target)
        original = (f"events {{}} http {{\n    server {{\n        listen 127.0.0.1:{port};\n"
                    f"        server_name {domain}; root html;\n    }}\n"
                    "    include sites-enabled/*.conf;\n}\n").encode()
        config.write_bytes(b"# retained \xff\n" + original)
        ctl = base / "ctl.sock"
        common = ["-p", base, "-c", config]
        stack.enter_context(process([args.barbican, *common], port, base/"daemon.log",
                                    dict(os.environ, BARBICAN_CONTROL_SOCKET=str(ctl), BARBICAN_STATE_DIR=str(base/"state"))))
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
        def rollback(record, *flags, success=True):
            result = subprocess.run([args.barbican, "rollback", record, *flags, *common,
                                     "--state-dir", state, "--socket", ctl, "--json"],
                                    capture_output=True, timeout=30)
            assert (result.returncode == 0) == success, result.stderr
            if success:
                assert b"PRIVATE KEY" not in result.stdout
                return json.loads(result.stdout)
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
        def generation():
            return json.loads(subprocess.check_output([args.barbican, "control", "status",
                                                       "--socket", ctl, "--json"]))["generation"]
        active = generation()
        assert rollback(imported["transaction"], "--dry-run")["action"] == "would_restore"
        assert generation() == active and peer(domain, https_port) == original_leaf
        assert rollback(imported["transaction"])["action"] == "rolled_back"
        assert config.read_bytes() == original_config
        assert not list((base / "managed-certificates").iterdir())
        active = generation()
        assert rollback(imported["transaction"])["action"] == "unchanged" and generation() == active
        assert command(*imp)[0]["action"] == "imported"
        assert command(*imp)[0]["action"]=="unchanged"
        assert command("renew",domain,"--force")[0]["action"]=="renewed"
        assert peer(domain,https_port)!=original_leaf
        assert command(*imp)[0]["action"]=="unchanged"
        assert snapshot(source)==saved and config.read_bytes().startswith(b"# retained \xff\n")
        issue=["issue",second,"--ca",directory,"--ca-bundle",trust,"--https-port",str(second_tls)]
        # A readable but nonstandard enable link must fail before making an order.
        link.unlink()
        link.symlink_to(site)
        command(*issue, "--dry-run", success=False)
        link.unlink()
        link.symlink_to(target)
        assert command(*issue,"--dry-run")[0]["action"]=="would_issue"
        assert command(*issue)[0]["action"]=="issued"
        assert link.readlink() == target and b"# barbican:begin certificate v1" in site.read_bytes()
        first=peer(second,second_tls)
        assert command(*issue)[0]["action"]=="unchanged"
        renewal = command("renew",second,"--force")[0]
        assert renewal["action"] == "renewed" and peer(second,second_tls) != first
        rollback(renewal["transaction"])
        assert peer(second,second_tls) == first
        # Set an actual ARI window in the past, then publish the policy via a
        # generation change. The daemon must perform renewal on its own.
        ca_management=json.loads((base/"pebble.json").read_text())["pebble"]["managementListenAddress"]
        def window(name, start=-120, end=-60):
            now=int(time.time())
            stamp=lambda n: datetime.fromtimestamp(n,timezone.utc).isoformat()
            window={"suggestedWindow":{"start":stamp(now+start),"end":stamp(now+end)}}
            payload={"Certificate":(base/"managed-certificates"/f"{name}.fullchain.pem").read_text(),
                     "ARIResponse":json.dumps(window)}
            req=Request(f"https://{ca_management}/set-renewal-info/",data=json.dumps(payload).encode(),
                        headers={"Content-Type":"application/json"})
            with urlopen(req,context=ssl.create_default_context(cafile=str(trust)),timeout=5) as r:
                assert r.status==200
        def policy(enabled):
            text=config.read_bytes()
            if text.startswith(b"barbican_acme on;\n"): text=text.split(b"\n",1)[1]
            config.write_bytes((b"barbican_acme on;\n" if enabled else b"")+text)
            reply=subprocess.run([args.barbican,"control","reload","--socket",ctl,"--json"],check=True,capture_output=True)
            assert json.loads(reply.stdout)["auto_renew"]==enabled
        before=peer(domain,https_port)
        window(domain)
        policy(True)
        deadline=time.monotonic()+35
        while peer(domain,https_port)==before:
            if time.monotonic()>deadline: raise TimeoutError("daemon failed to renew a due certificate")
            time.sleep(.1)
        # Publication precedes journal commit. Wait for the worker to release its lock.
        while True:
            result=subprocess.run([args.barbican,"cert","renew","--all","--scheduled","--json",*common,
                                   "--state-dir",state,"--socket",ctl],capture_output=True,timeout=10)
            if result.returncode==0:break
            if time.monotonic()>deadline:raise RuntimeError(result.stderr)
            time.sleep(.1)
        assert all(r["action"]=="other_scheduler" for r in json.loads(result.stdout)["certificates"])
        policy(False)
        command("renew",second,"--force")
        before=peer(second,second_tls)
        window(second)
        results=command("renew","--all","--scheduled")
        assert any(r["name"]==second and r["action"]=="renewed" for r in results)
        assert peer(second,second_tls)!=before
        def inventory(store):
            return json.loads(subprocess.check_output([args.barbican, "cert", "show", second, "--json",
                                                       *common, "--state-dir", store]))[0]
        empty = base / "absent-schedule-store"
        assert inventory(empty)["renewal_source"] == "expiry_threshold" and not empty.exists()
        assert inventory(state)["renewal_source"] == "expiry_threshold"
        now = int(time.time())
        window(second, 600, 800)
        assert command("renew", second)[0]["action"] == "unchanged"
        plan = inventory(state)
        assert plan["renewal_source"] == "scheduler_cache" and now+599 <= plan["renew_at"] <= now+805
        revoked = command("revoke",second,"--reason","superseded")[0]
        assert revoked["action"] == "revoked"
        assert inventory(state)["renew_at"] is None and inventory(state)["renewal_source"] == "revoked"
        rollback(revoked["transaction"], success=False)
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

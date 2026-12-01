"""Verify the service account in a disposable systemd-sysusers database."""
import os
from pathlib import Path
import subprocess
import tempfile

RULE = Path(__file__).resolve().parents[2] / "packaging/sysusers.d/barbican.conf"


def provision(root):
    subprocess.run(["systemd-sysusers", "--root", root, RULE], check=True, capture_output=True)
    records = {}
    for filename in ("passwd", "group"):
        data = (root / "etc" / filename).read_bytes()
        record, = (line.split(b":") for line in data.splitlines() if line.startswith(b"barbican:"))
        records[filename] = record
    return records


def verify(existing):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        etc = root / "etc"
        etc.mkdir()
        if existing:
            (etc / "passwd").write_text("barbican:x:477:478:Existing account:/srv/existing:/usr/sbin/nologin\n")
            (etc / "group").write_text("barbican:x:478:\n")
        first = provision(root)
        user, group = first["passwd"], first["group"]
        uid, gid = int(user[2]), int(group[2])
        assert uid > 0 and gid > 0 and int(user[3]) == gid
        if existing:
            assert (uid, gid, user[5]) == (477, 478, b"/srv/existing")
        else:
            assert user[5:] == [b"/nonexistent", b"/usr/sbin/nologin"]
        key = root / "test.key"
        key.write_bytes(b"fixture")
        key.chmod(0o600)
        os.chown(key, uid, gid)
        assert provision(root) == first
        st = key.stat()
        assert (st.st_uid, st.st_gid, st.st_mode & 0o7777) == (uid, gid, 0o600)


if __name__ == "__main__":
    verify(False)
    verify(True)
    print("New and existing service accounts retained their identities and private key ownership.")

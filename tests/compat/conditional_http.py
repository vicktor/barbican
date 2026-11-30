"""Differential cases for static byte ranges and HTTP preconditions."""
from email.utils import formatdate
from http.client import HTTPConnection
import os

MTIME = 1_700_000_000
CONTENT = bytes(range(256))
TAG = f'"{MTIME:x}-{len(CONTENT):x}"'
DATE = formatdate(MTIME, usegmt=True)
OLDER = formatdate(MTIME - 1, usegmt=True)
NEWER = formatdate(MTIME + 1, usegmt=True)
PATH = "/validators.jpg"
FIELDS = ("content-type", "content-length", "content-range", "accept-ranges", "etag", "last-modified")


def collect(port, root):
    fixture = root / PATH[1:]
    fixture.write_bytes(CONTENT)
    os.utime(fixture, (MTIME, MTIME))
    results = {}
    for method in ("GET", "HEAD"):
        for value, status in (
            (None, 200), ("items=0-4", 200), ("bytes=", 200), ("BYTES=1-3", 206),
            ("bytes=0-0", 206), ("bytes=10-", 206), ("bytes=-16", 206), ("bytes=-999", 206),
            ("bytes=0-999", 206), ("bytes=255-", 206), ("bytes=256-", 416),
            ("bytes=4-1", 416), ("bytes=-0", 416), ("bytes=xxx", 416),
            ("bytes=99999999999999999999-", 416), ("bytes=0-1,", 416),
            ("bytes=1-2,4-6", 206), ("bytes=8-9,1-2", 206),
            ("bytes=1-3,2-5", 206), ("bytes=1-3,999-", 206), ("bytes=0-255,1-2", 200),
            ("bytes= 1 - 4 , 10 - 12", 206),
        ):
            headers = {} if value is None else {"Range": value}
            key = (method, PATH, value)
            results[key] = response(port, method, PATH, headers, status)
        for headers, status in (
            ({"If-Match": TAG}, 200), ({"If-Match": "*"}, 200),
            ({"If-Match": "W/" + TAG}, 412), ({"If-Match": '"miss", ' + TAG}, 200),
            ({"If-None-Match": TAG}, 304), ({"If-None-Match": "*"}, 304),
            ({"If-None-Match": '"miss", W/' + TAG}, 304), ({"If-None-Match": '"miss"'}, 200),
            ({"If-Modified-Since": DATE}, 304), ({"If-Modified-Since": NEWER}, 200),
            ({"If-Modified-Since": OLDER}, 200), ({"If-Modified-Since": "invalid"}, 200),
            ({"If-Modified-Since": "Tuesday, 14-Nov-23 22:13:20 GMT"}, 304),
            ({"If-Modified-Since": "Tue Nov 14 22:13:20 2023"}, 304),
            ({"If-Unmodified-Since": OLDER}, 412), ({"If-Unmodified-Since": DATE}, 200),
            ({"If-Unmodified-Since": NEWER}, 200), ({"If-Unmodified-Since": "invalid"}, 412),
            ({"Range": "bytes=3-5", "If-Range": TAG}, 206),
            ({"Range": "bytes=3-5", "If-Range": DATE}, 206),
            ({"Range": "bytes=3-5", "If-Range": "W/" + TAG}, 200),
            ({"Range": "bytes=3-5", "If-Range": NEWER}, 200),
            ({"Range": "bytes=3-5", "If-Range": '"miss"'}, 200),
            ({"Range": "bytes=3-5", "If-Range": "invalid"}, 200),
            ({"Range": "bytes=999-", "If-None-Match": TAG}, 304),
            ({"Range": "bytes=999-", "If-Match": '"miss"'}, 412),
            ({"If-Match": TAG, "If-Unmodified-Since": OLDER}, 412),
            ({"If-None-Match": TAG, "If-Modified-Since": NEWER}, 200),
            ({"If-None-Match": '"miss"', "If-Modified-Since": DATE}, 200),
            ({"If-None-Match": TAG, "If-Modified-Since": DATE}, 304),
        ):
            key = (method, PATH, tuple(headers.items()))
            results[key] = response(port, method, PATH, headers, status)
        for value, status in (("bytes=0-", 200), ("bytes=1-", 416), ("bytes=-10", 200)):
            results[method, "/empty", value] = response(port, method, "/empty", {"Range": value}, status)

    # A HEAD or 304 must leave the next status line aligned on the same socket.
    conn = HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        conn.connect()
        original = conn.sock
        for method, headers, expected, payload in (
            ("HEAD", {"Range": "bytes=0-1,4-6"}, 206, b""),
            ("GET", {"If-None-Match": TAG}, 304, b""),
            ("GET", {"If-Range": TAG, "Range": "bytes=16-19"}, 206, CONTENT[16:20]),
            ("GET", {}, 200, CONTENT),
        ):
            conn.request(method, PATH, headers=headers)
            reply = conn.getresponse()
            assert (reply.status, reply.read()) == (expected, payload) and conn.sock is original
    finally:
        conn.close()
    # nginx uses the first Range field and rejects repeated precondition fields.
    for field in ("Range", "If-Range", "If-Match", "If-None-Match",
                  "If-Modified-Since", "If-Unmodified-Since"):
        conn = HTTPConnection("127.0.0.1", port, timeout=3)
        try:
            conn.putrequest("GET", PATH)
            conn.putheader(field, "bytes=1-3" if field == "Range" else TAG)
            conn.putheader(field, "bytes=8-9" if field == "Range" else TAG)
            conn.endheaders()
            reply = conn.getresponse()
            body = reply.read()
            if field == "Range":
                assert (reply.status, body) == (206, CONTENT[1:4])
            else:
                assert reply.status == 400, field
        finally:
            conn.close()
    # Replace the directory entry with a same-size file and a different mtime.
    replacement = root / "replacement"
    replacement.write_bytes(CONTENT[::-1])
    os.utime(replacement, (MTIME + 1, MTIME + 1))
    replacement.replace(fixture)
    for field in ("If-None-Match", "If-Range"):
        headers = {field: TAG}
        if field == "If-Range":
            headers["Range"] = "bytes=0-3"
        item = response(port, "GET", PATH, headers, 200)
        assert item[-1] == CONTENT[::-1] and item[1]["etag"] != TAG
        results["replaced", field] = item
    return results


def response(port, method, path, headers, expected):
    conn = HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        conn.request(method, path, headers=headers)
        reply = conn.getresponse()
        body = reply.read()
        assert reply.status == expected, (method, path, headers, reply.status, expected)
        fields = {k: reply.getheader(k) for k in FIELDS}
        if method == "HEAD" or expected == 304:
            assert body == b""
        elif fields["content-length"] is not None:
            assert len(body) == int(fields["content-length"])
        if fields["content-type"] and fields["content-type"].startswith("multipart/byteranges; boundary="):
            boundary = fields["content-type"].split("boundary=", 1)[1]
            fields["content-type"] = "multipart/byteranges; boundary=BOUNDARY"
            body = body.replace(b"--" + boundary.encode(), b"--BOUNDARY")
        elif expected in (412, 416):
            # Footers identify the actual server. Account for the branding in HEAD lengths too.
            brand = reply.getheader("Server")
            fields["content-length"] = str(int(fields["content-length"]) - len(brand))
            body = body.replace(brand.encode(), b"SERVER")
        return (reply.status, reply.reason), fields, body
    finally:
        conn.close()

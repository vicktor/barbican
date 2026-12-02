"""Verify default CONNECT rejection before returns, files and a fixed reverse proxy."""
import argparse
import os
from pathlib import Path
import socket
import tempfile

from client_body_size import ports, process


def run(args):
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp, socket.socket() as origin:
        origin.bind(("127.0.0.1",0))
        origin.listen()
        origin.settimeout(.1)
        destination = f"127.0.0.1:{origin.getsockname()[1]}"
        base = Path(tmp)
        port, = ports(1)
        (base/"logs").mkdir()
        (base/"html").mkdir()
        config = base/"main.conf"
        config.write_text(f"""events {{}} http {{ root html; server {{ listen 127.0.0.1:{port};
          server_name app.test; location /rewrite {{ return 200 ok; }}
          location /app {{ proxy_pass http://{destination}; }} }} }}""")
        for binary, extra in [(args.nginx,["-g","daemon off;"]),(args.barbican,[])]:
            with process([binary,"-c",config,"-p",str(base)+"/",*extra],port,base/"daemon.log",dict(os.environ)):
                for path, code in [(destination,400),("/rewrite",405),("/app",405),("/static",405)]:
                    with socket.create_connection(("127.0.0.1",port),timeout=3) as client:
                        client.sendall(f"CONNECT {path} HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n".encode())
                        response = client.makefile("rb").readline()
                        assert response.startswith(f"HTTP/1.1 {code} ".encode()),(binary,path,response)
                try:
                    unexpected, _ = origin.accept()
                except TimeoutError:
                    pass
                else:
                    unexpected.close()
                    raise AssertionError("an application connection was opened")
    print("Both servers rejected all four CONNECT requests before contacting the loopback destination.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("nginx","barbican"):
        parser.add_argument("--"+name,type=Path,required=True)
    run(parser.parse_args())

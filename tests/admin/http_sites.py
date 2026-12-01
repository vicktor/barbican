"""Install portable redirect and HTTP reverse proxy sites and compare their wire behavior."""
import argparse
import base64
import socket
import socketserver
from contextlib import ExitStack
from http.client import HTTPConnection, parse_headers
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'compat'))
from proxy_websocket import accept, frame, read_frame
from php_fpm import port
from tls_http import running


class Origin(BaseHTTPRequestHandler):
    def handle_request(self):
        data = self.rfile.read(int(self.headers.get('Content-Length', 0)))
        fields = [self.path, self.headers['Host'], self.headers['X-Forwarded-For'],
                  self.headers['X-Forwarded-Proto'], data.hex()]
        body = json.dumps(fields).encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(body)

    do_GET = do_POST = do_HEAD = handle_request

    def log_message(self, *args):
        pass


class PythonApplication(Origin):
    protocol_version = 'HTTP/1.1'

    def do_GET(self):
        if self.path != '/socket':
            self.handle_request()
            return
        assert self.headers['Connection'].lower() == 'upgrade'
        assert self.headers['Upgrade'].lower() == 'websocket'
        self.send_response(101)
        self.send_header('Connection', 'upgrade')
        self.send_header('Upgrade', 'websocket')
        self.send_header('Sec-WebSocket-Accept', accept(self.headers['Sec-WebSocket-Key']))
        self.end_headers()
        self.wfile.write(frame(1, b'ready'))
        opcode, _, payload = read_frame(self.rfile, masked=True)
        self.wfile.write(frame(opcode, payload))
        self.close_connection = True


def websocket(listen):
    key = base64.b64encode(os.urandom(16)).decode()
    with socket.create_connection(('127.0.0.1',listen),timeout=4) as client, client.makefile('rb') as stream:
        client.sendall(('GET /socket HTTP/1.1\r\nHost: python.test\r\nConnection: Upgrade\r\n'
            f'Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n\r\n').encode())
        assert stream.readline().startswith(b'HTTP/1.1 101 ')
        assert parse_headers(stream)['Sec-WebSocket-Accept'] == accept(key)
        assert read_frame(stream) == (1,True,b'ready')
        client.sendall(frame(2,b'hello\x00',masked=True))
        assert read_frame(stream) == (2,True,b'hello\x00')


def exercise(args):
    with tempfile.TemporaryDirectory(dir='/tmp',prefix='bc-app-sites-') as tmp, ExitStack() as stack:
        base=Path(tmp).resolve()
        listen=port()
        for folder in ('sites-available','sites-enabled','logs','html'):
            (base/folder).mkdir()
        (base/'html/index.html').write_text('fallback')
        sock_path = base / 'python app.sock'
        (base/'main.conf').write_text(f"""pid logs/web.pid; error_log stderr; events {{}} http {{ access_log off;
            server {{ listen 127.0.0.1:{listen}; server_name default.test; root html;
                location /unix/ {{ proxy_pass "http://unix:{sock_path}:/rewritten/"; }}
                location /offline {{ proxy_pass "http://unix:{base}/missing.sock"; }} }}
            include sites-enabled/*.conf; }}""")
        common=['-p',str(base)+'/', '-c','main.conf']
        origin=stack.enter_context(ThreadingHTTPServer(('127.0.0.1',0), Origin))
        thread=threading.Thread(target=origin.serve_forever)
        thread.start()
        stack.callback(thread.join)
        stack.callback(origin.shutdown)
        app = stack.enter_context(socketserver.ThreadingUnixStreamServer(str(sock_path), PythonApplication))
        worker = threading.Thread(target=app.serve_forever)
        worker.start()
        stack.callback(worker.join)
        stack.callback(app.shutdown)
        env={'BARBICAN_CONTROL_SOCKET':str(base/'ctl'), 'BARBICAN_STATE_DIR':str(base/'state')}
        stack.enter_context(patch.dict(os.environ,env))
        def create(name,kind,target,ok=True):
            result=subprocess.run([args.barbican,'site','new',name,'--type',kind,'--https','off',
                    '--upstream',target,'--root',base/'html','--listen',f'127.0.0.1:{listen}',
                    '--json',*common], capture_output=True)
            assert (result.returncode==0)==ok,(kind,result.stderr)
        def verify():
            conn=HTTPConnection('127.0.0.1',listen,timeout=4)
            try:
                path='/some/a%20b?x=3&y=%2F'
                conn.request('POST',path,b'\x00\xff',headers={'Host':'proxy.test'})
                res=conn.getresponse()
                assert res.status==200 and json.loads(res.read())==[path,'proxy.test','127.0.0.1','http','00ff']
                conn.request('POST',path,b'python',headers={'Host':'python.test'})
                res=conn.getresponse()
                assert res.status==200 and json.loads(res.read())==[path,'python.test','127.0.0.1','http','707974686f6e']
                conn.request('GET','/unix/item?q=42',headers={'Host':'default.test'})
                res=conn.getresponse()
                assert res.status==200 and json.loads(res.read())[:2]==['/rewritten/item?q=42','localhost']
                conn.request('GET','/offline',headers={'Host':'default.test'})
                res=conn.getresponse()
                assert res.status==502
                res.read()
                websocket(listen)
                conn.request('GET',path,headers={'Host':'move.test'})
                res=conn.getresponse()
                assert (res.status,res.headers['Location'])==(308,'https://canonical.test:4443'+path)
                res.read()
            finally:
                conn.close()
        with running([args.barbican,*common],listen):
            create('python.test','python',str(sock_path))
            create('bad.test','redirect','https://good.test/$host',False)
            create('move.test','redirect','https://canonical.test:4443')
            create('proxy.test','proxy',f'127.0.0.1:{origin.server_port}')
            verify()
        subprocess.run([args.nginx,*common,'-t'],capture_output=True,check=True)
        with running([args.nginx,*common,'-g','daemon off;'],listen):
            verify()
        print('Portable redirect, proxy and Python sites matched nginx over TCP, Unix HTTP and WebSocket.')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for tool in ('barbican','nginx'):
        parser.add_argument('--'+tool,type=Path,required=True)
    exercise(parser.parse_args())

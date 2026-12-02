"""Compare the standard uwsgi_params/scgi_params includes against independent application sockets."""
import argparse
from contextlib import ExitStack
from http.client import HTTPConnection
import json
import re
from pathlib import Path
import shutil
import socket
import socketserver
import struct
import subprocess
import tempfile
import threading
import time

from php_fpm import port
from tls_http import running


class Gateway(socketserver.StreamRequestHandler):
    def handle(self):
        if self.server.protocol == 'scgi':
            digits = bytearray()
            while (c := self.rfile.read(1)) != b':':
                assert c.isdigit() and len(digits) < 6
                digits.extend(c)
            raw = self.rfile.read(int(digits)).split(b'\0')
            assert raw.pop() == b'' and raw[0] == b'CONTENT_LENGTH'
            assert self.rfile.read(1) == b','
            fields = dict(zip(raw[::2], raw[1::2], strict=True))
            assert 2*len(fields) == len(raw) and fields[b'SCGI'] == b'1'
        else:
            mod, size, mod2 = struct.unpack('<BHB', self.rfile.read(4))
            assert (mod,mod2)==(0,0)
            data = self.rfile.read(size)
            fields = {}
            def field(data):
                size, = struct.unpack('<H', data[:2])
                assert len(data) >= size+2
                return data[2:2+size], data[2+size:]
            while data:
                key, data = field(data)
                value, data = field(data)
                fields[key] = value
        entity = self.rfile.read(int(fields.get(b'CONTENT_LENGTH') or 0))
        data = json.dumps({k.decode():v.decode() for k,v in fields.items()
                           if k not in (b'REMOTE_PORT',b'SERVER_PORT')}, sort_keys=True).encode()+b'\n'+entity
        self.wfile.write(b'Status: 202 Accepted\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n'
                         +f'Content-Type: application/octet-stream\r\nContent-Length: {len(data)}\r\n\r\n'.encode()+data)


def start_server(stack, server):
    stack.enter_context(server)
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    stack.callback(thread.join)
    stack.callback(server.shutdown)


def refused_reload(binary, options, log):
    offset = log.stat().st_size
    subprocess.run([binary,*options,'-s','reload'],check=True,capture_output=True,timeout=5)
    for _ in range(150):
        if b'changing sandbox permissions requires a restart' in log.read_bytes()[offset:]:
            return
        time.sleep(.025)
    raise AssertionError('missing refusal of a new application socket grant')


def check_reload_refuses_new_port(binary, options, conf, base, listen):
    original = conf.read_text()
    with socket.socket() as other:
        other.bind(('127.0.0.1', 0))
        other.listen()
        other.settimeout(.1)
        candidate, count = re.subn(r'scgi_pass 127[.]0[.]0[.]1:\d+;', f'scgi_pass 127.0.0.1:{other.getsockname()[1]};', original, count=1)
        assert count == 1
        conf.write_text(candidate)
        try:
            refused_reload(binary, options, base / 'logs/error.log')
            conn = HTTPConnection('127.0.0.1',listen,timeout=3)
            try:
                conn.request('GET','/scgi/tcp/after-reload',headers={'Host':'gateway.test'})
                reply = conn.getresponse()
                assert reply.status == 202
                reply.read()
            finally:
                conn.close()
            try:
                unexpected, _ = other.accept()
            except TimeoutError:
                pass
            else:
                unexpected.close()
                raise AssertionError('the replacement application received a connection')
        finally:
            conf.write_text(original)


def check_rotated_socket(binary, options, base, listen, protocol, sandboxed):
    active = base / f'{protocol}.sock'
    saved = base / f'{protocol}-old.sock'
    other = base / f'{protocol}-next.sock'
    requests = []

    class Replacement(Gateway):
        def handle(self):
            requests.append(1)
            super().handle()

    def status():
        conn = HTTPConnection('127.0.0.1', listen, timeout=3)
        try:
            conn.request('GET', f'/{protocol}/unix/rotate', headers={'Host': 'gateway.test'})
            reply = conn.getresponse()
            reply.read()
            return reply.status
        finally:
            conn.close()

    with ExitStack() as stack:
        backend = socketserver.ThreadingUnixStreamServer(str(other), Replacement)
        backend.protocol = protocol
        start_server(stack, backend)
        active.rename(saved)
        try:
            other.rename(active)
            try:
                assert status() == (502 if sandboxed else 202)
                assert len(requests) == (0 if sandboxed else 1)
                if sandboxed:
                    refused_reload(binary, options, base / 'logs/error.log')
            finally:
                active.rename(other)
        finally:
            saved.rename(active)
        assert status() == 202
    other.unlink()


def run(args):
    with ExitStack() as stack:
        base=Path(stack.enter_context(tempfile.TemporaryDirectory(dir='/tmp',prefix='bc-gw-'))).resolve()
        (base / 'logs').mkdir(mode=0o700)
        (base / 'html').mkdir()
        conf_dir = base / 'conf'
        conf_dir.mkdir()
        transports = ('tcp',) if args.sandbox_tcp else ('unix',) if args.sandbox_unix else ('tcp','unix')
        addr=port()
        routes=[]
        for protocol in ('uwsgi','scgi'):
            shutil.copyfile(Path(__file__).resolve().parents[1]/'configs/shared'/f'{protocol}_params',conf_dir/f'{protocol}_params')
            for transport in transports:
                if transport=='unix':
                    path=str(base/f'{protocol}.sock')
                    server=socketserver.ThreadingUnixStreamServer(path,Gateway)
                    target='unix:'+path
                else:
                    server=socketserver.ThreadingTCPServer(('127.0.0.1',0),Gateway)
                    target=f'127.0.0.1:{server.server_address[1]}'
                server.protocol=protocol
                start_server(stack,server)
                routes.append(f'location /{protocol}/{transport}/ {{ include {protocol}_params; {protocol}_pass {target}; }}')
            if args.sandbox_tcp:
                inactive = stack.enter_context(socket.socket())
                inactive.bind(('127.0.0.1',0))
                target = f'127.0.0.1:{inactive.getsockname()[1]}'
            else:
                unavailable = str(base / f'{protocol}-offline.sock')
                if args.sandbox_unix:
                    inactive = stack.enter_context(socket.socket(socket.AF_UNIX))
                    inactive.bind(unavailable)
                target = 'unix:' + unavailable
            routes.append(f'location /offline/{protocol} {{ {protocol}_pass {target}; }}')
        if args.uwsgi:
            path=base/'wsgi.sock'
            app=base/'app.py'
            app.write_text('def application(env, start_response):\n'
                           '    data=env["PATH_INFO"].encode()+b"|"+env["wsgi.input"].read(int(env["CONTENT_LENGTH"] or 0))\n'
                           '    start_response("201 Created",[("Content-Type","text/plain"),("Content-Length",str(len(data)))])\n'
                           '    return [data]\n')
            extra=['--plugin','python3'] if args.uwsgi_plugin else []
            endpoint = f'127.0.0.1:{port()}' if args.sandbox_tcp else str(path)
            proc=subprocess.Popen([args.uwsgi,*extra,'--master','--die-on-term','--need-app','--socket',endpoint,
                                   '--wsgi-file',app],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            def stop():
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait(timeout=10)
            stack.callback(stop)
            for _ in range(150):
                if args.sandbox_tcp:
                    with socket.socket() as check:
                        if check.connect_ex(('127.0.0.1',int(endpoint.rsplit(':',1)[1]))) == 0:
                            break
                elif path.exists():
                    break
                assert proc.poll() is None, 'uWSGI failed to start'
                time.sleep(.04)
            target = endpoint if args.sandbox_tcp else f'unix:{path}'
            routes.append(f'location /real/ {{ include uwsgi_params; uwsgi_pass {target}; }}')
        main=conf_dir/'main.conf'
        main.write_text(f'pid logs/server.pid; error_log logs/error.log info; events {{}} http {{ access_log off; server {{ '
                        f'listen 127.0.0.1:{addr}; server_name gateway.test; root html; ' + '\n'.join(routes)+' } }')
        options=['-p',str(base)+'/', '-c',str(main)]
        def exercise(binary,is_nginx):
            extra = ['-g', 'daemon off;'] if is_nginx else (['-g','barbican_sandbox on;'] if args.sandbox_tcp or args.sandbox_unix else [])
            check = subprocess.run([binary,*options,*extra,'-t'],capture_output=True)
            assert check.returncode == 0, (binary, check.stderr)
            out=[]
            with running([binary,*options,*extra],addr):
                conn=HTTPConnection('127.0.0.1',addr,timeout=5)
                try:
                    for proto in ('uwsgi','scgi'):
                        for t in transports:
                            target=f'/{proto}/{t}/data?q=a%20b'
                            for method in ('GET','POST','HEAD'):
                                payload=b'\x00\xffxyz' if method=='POST' else None
                                conn.request(method,target,payload,headers={'Host':'gateway.test','Content-Type':'application/octet-stream',
                                                                         'X-User':'demo','Cookie':'a=b'})
                                res=conn.getresponse()
                                data=res.read()
                                assert res.status==202 and res.headers.get_all('Set-Cookie')==['a=1','b=2'],(proto,t,method,res.status,data)
                                if method!='HEAD':
                                    hdr,_,received=data.partition(b'\n')
                                    fields=json.loads(hdr)
                                    assert fields['REQUEST_URI']==target and fields['HTTP_X_USER']=='demo' and received==(payload or b'')
                                out.append((res.status,data,res.headers['Content-Length']))
                        conn.request('GET',f'/offline/{proto}',headers={'Host':'gateway.test'})
                        res=conn.getresponse()
                        assert res.status==502
                        res.read()
                    if args.uwsgi:
                        conn.request('POST','/real/test',b'\x00wsgi',headers={'Host':'gateway.test'})
                        res=conn.getresponse()
                        data=res.read()
                        assert (res.status,data)==(201,b'/real/test|\x00wsgi'),(res.status,data)
                finally:
                    conn.close()
                if args.sandbox_unix:
                    for protocol in ('uwsgi','scgi'):
                        check_rotated_socket(binary, options, base, addr, protocol, not is_nginx)
                if args.sandbox_tcp and not is_nginx:
                    check_reload_refuses_new_port(binary, options, main, base, addr)
            return out
        reference=exercise(args.nginx,True)
        actual=exercise(args.barbican,False)
        for a,b in zip(reference,actual,strict=True):
            assert a==b,(a,b)
        print(f'SCGI and uwsgi matched nginx over {transports} for GET, binary POST, HEAD, repeated cookies and unavailable applications. Sandbox active: {args.sandbox_tcp or args.sandbox_unix}.')
        if args.uwsgi:
            print('The real uWSGI application served the same WSGI environment and binary POST response through both frontends.')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for tool in ('nginx','barbican','uwsgi'):
        parser.add_argument('--'+tool,type=Path,required=tool!='uwsgi')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--sandbox-unix', action='store_true', help='compare pathname sockets with Landlock ABI 9 active')
    mode.add_argument('--sandbox-tcp', action='store_true', help='compare TCP endpoints with the Linux frontend confined')
    parser.add_argument('--uwsgi-plugin',action='store_true',help='load the packaged Python 3 plugin')
    run(parser.parse_args())

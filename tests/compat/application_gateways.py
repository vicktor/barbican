"""Compare the standard uwsgi_params/scgi_params includes against independent application sockets."""
import argparse
from contextlib import ExitStack
from http.client import HTTPConnection
import json
from pathlib import Path
import shutil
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


def run(args):
    with ExitStack() as stack:
        base=Path(stack.enter_context(tempfile.TemporaryDirectory(dir='/tmp',prefix='bc-gw-'))).resolve()
        for sub in ('logs','html'):
            (base/sub).mkdir()
        addr=port()
        routes=[]
        for protocol in ('uwsgi','scgi'):
            shutil.copyfile(Path(__file__).resolve().parents[1]/'configs/shared'/f'{protocol}_params',base/f'{protocol}_params')
            for transport in ('tcp','unix'):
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
            routes.append(f'location /offline/{protocol} {{ {protocol}_pass unix:{base}/missing; }}')
        if args.uwsgi:
            path=base/'wsgi.sock'
            app=base/'app.py'
            app.write_text('def application(env, start_response):\n'
                           '    data=env["PATH_INFO"].encode()+b"|"+env["wsgi.input"].read(int(env["CONTENT_LENGTH"] or 0))\n'
                           '    start_response("201 Created",[("Content-Type","text/plain"),("Content-Length",str(len(data)))])\n'
                           '    return [data]\n')
            extra=['--plugin','python3'] if args.uwsgi_plugin else []
            proc=subprocess.Popen([args.uwsgi,*extra,'--master','--die-on-term','--need-app','--socket',path,
                                   '--wsgi-file',app],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            def stop():
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait(timeout=10)
            stack.callback(stop)
            for _ in range(150):
                if path.exists(): break
                assert proc.poll() is None, 'uWSGI failed to start'
                time.sleep(.04)
            routes.append(f'location /real/ {{ include uwsgi_params; uwsgi_pass unix:{path}; }}')
        main=base/'main.conf'
        main.write_text(f'pid logs/server.pid; error_log stderr; events {{}} http {{ access_log off; server {{ '
                        f'listen 127.0.0.1:{addr}; server_name gateway.test; root html; ' + '\n'.join(routes)+' } }')
        options=['-p',str(base)+'/', '-c','main.conf']
        def exercise(binary,is_nginx):
            subprocess.run([binary,*options,'-t'],check=True,capture_output=True)
            out=[]
            with running([binary,*options,*(['-g','daemon off;'] if is_nginx else [])],addr):
                conn=HTTPConnection('127.0.0.1',addr,timeout=5)
                try:
                    for proto in ('uwsgi','scgi'):
                        for t in ('unix','tcp'):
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
            return out
        reference=exercise(args.nginx,True)
        actual=exercise(args.barbican,False)
        for a,b in zip(reference,actual,strict=True):
            assert a==b,(a,b)
        print('SCGI and uwsgi matched nginx over Unix and TCP for GET, binary POST, HEAD, repeated cookies and unavailable applications.')
        if args.uwsgi:
            print('The real uWSGI application served the same WSGI environment and binary POST response through both frontends.')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for tool in ('nginx','barbican','uwsgi'):
        parser.add_argument('--'+tool,type=Path,required=tool!='uwsgi')
    parser.add_argument('--uwsgi-plugin',action='store_true',help='load the packaged Python 3 plugin')
    run(parser.parse_args())

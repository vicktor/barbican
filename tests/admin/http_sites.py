"""Install portable redirect and HTTP reverse proxy sites and compare their wire behavior."""
import argparse
from contextlib import ExitStack
from http.client import HTTPConnection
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


def exercise(args):
    with tempfile.TemporaryDirectory(dir='/tmp',prefix='bc-app-sites-') as tmp, ExitStack() as stack:
        base=Path(tmp).resolve()
        listen=port()
        for folder in ('sites-available','sites-enabled','logs','html'):
            (base/folder).mkdir()
        (base/'html/index.html').write_text('fallback')
        (base/'main.conf').write_text(f"""pid logs/web.pid; error_log stderr; events {{}} http {{ access_log off;
            server {{ listen 127.0.0.1:{listen}; server_name default.test; root html; }}
            include sites-enabled/*.conf; }}""")
        common=['-p',str(base)+'/', '-c','main.conf']
        origin=stack.enter_context(ThreadingHTTPServer(('127.0.0.1',0), Origin))
        thread=threading.Thread(target=origin.serve_forever)
        thread.start()
        stack.callback(thread.join)
        stack.callback(origin.shutdown)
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
                conn.request('GET',path,headers={'Host':'move.test'})
                res=conn.getresponse()
                assert (res.status,res.headers['Location'])==(308,'https://canonical.test:4443'+path)
                res.read()
            finally:
                conn.close()
        with running([args.barbican,*common],listen):
            create('bad.test','redirect','https://good.test/$host',False)
            create('move.test','redirect','https://canonical.test:4443')
            create('proxy.test','proxy',f'127.0.0.1:{origin.server_port}')
            verify()
        subprocess.run([args.nginx,*common,'-t'],capture_output=True,check=True)
        with running([args.nginx,*common,'-g','daemon off;'],listen):
            verify()
        print('Portable redirect and HTTP reverse proxy sites matched nginx.')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for tool in ('barbican','nginx'):
        parser.add_argument('--'+tool,type=Path,required=True)
    exercise(parser.parse_args())

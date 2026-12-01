"""Install a static site and compare cache policy and negotiated representations with nginx."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from email.utils import parsedate_to_datetime
import gzip
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'compat'))
from php_fpm import port
from tls_http import running


def run(args):
    with tempfile.TemporaryDirectory(dir='/tmp',prefix='bc-gzip-') as tmp:
        base=Path(tmp).resolve()
        addr=port()
        for folder in ('logs','sites-available','sites-enabled','public','fallback'):
            (base/folder).mkdir()
        root=base/'public'
        payload=b'body { color: red }\n'*80
        encoded=gzip.compress(payload,mtime=0)
        (root/'index.html').write_bytes(b'home')
        (root/'index.html.gz').write_bytes(gzip.compress(b'home',mtime=0))
        (root/'site.css').write_bytes(payload)
        (root/'site.css.gz').write_bytes(encoded)
        (root/'only.js.gz').write_bytes(encoded)
        (root/'plain.js').write_bytes(b'plain')
        (root/'.private.css').write_bytes(b'hidden')
        (base/'fallback/index.html').write_bytes(b'fallback')
        (root/'file').write_bytes(payload)
        (root/'file.gz').write_bytes(encoded)
        (base/'main.conf').write_text(f'pid logs/server.pid; error_log stderr; events {{}} http {{ access_log off; '
            f'types {{ text/css css; text/html html; }} server {{ listen 127.0.0.1:{addr}; server_name other.test; root public; expires max; '
            'location = /file { gzip_static always; } location /negative { expires -1h; return 200 ok; } '
            'location /zero { expires 0; return 302 /; } location /epoch { expires epoch; return 200 ok; } '
            'location /off { expires off; return 200 ok; } location /missing { return 404; } } '
            'include sites-enabled/*.conf; }')
        conf=['-p',str(base)+'/', '-c','main.conf']
        env=dict(os.environ,BARBICAN_STATE_DIR=str(base/'state'),BARBICAN_CONTROL_SOCKET=str(base/'ctl'))
        def request(path='/site.css',accept=None,method='GET', extra=None):
            conn=HTTPConnection('127.0.0.1',addr,timeout=5)
            try:
                fields={'Host':'assets.test','Accept-Encoding':accept or 'identity',**(extra or {})}
                conn.request(method,path,headers=fields)
                r=conn.getresponse(); body=r.read()
                hdr={k.lower():v for k,v in r.getheaders()}
                date=hdr.get('date')
                if fields['Host']=='other.test':
                    ttl=parsedate_to_datetime(hdr['expires']) if 'expires' in hdr else None
                    if path=='/negative':
                        assert abs((ttl-parsedate_to_datetime(date)).total_seconds()+3600)<=1
                        assert hdr['cache-control']=='no-cache'
                    if path=='/zero':
                        assert abs((ttl-parsedate_to_datetime(date)).total_seconds())<=1
                        assert hdr['cache-control']=='max-age=0'
                    if path=='/file':
                        assert hdr['expires']=='Thu, 31 Dec 2037 23:55:55 GMT' and hdr['cache-control']=='max-age=315360000'
                        assert body==encoded and hdr.get('vary') is None
                    if path=='/epoch':
                        assert hdr['expires']=='Thu, 01 Jan 1970 00:00:01 GMT' and hdr['cache-control']=='no-cache'
                    if path in ('/off','/missing'):
                        assert ttl is None and 'cache-control' not in hdr
                elif 'expires' in hdr and date:
                    ttl=(parsedate_to_datetime(hdr['expires'])-parsedate_to_datetime(date)).total_seconds()
                    assert abs(ttl-604800)<=1,(path,ttl)
                selected={k:hdr.get(k) for k in ('cache-control','content-encoding','content-type','vary','etag','content-range','content-length','last-modified')}
                if r.status>=400:
                    selected.pop('content-length')
                    body=b''
                return r.status,selected,body
            finally:
                conn.close()

        def exercise():
            output=[]
            for enc in ('identity','gzip','GZIP','br, gzip;q=0.1','gzip;q=0','gzip;q=0.000','gzip;q=0.001','gzip;q=1.1','*'):
                row=request(accept=enc)
                assert row[0]==200 and row[1]['cache-control']=='max-age=604800'
                assert row[1]['vary']=='Accept-Encoding' and row[1]['content-type']=='text/css'
                assert row[2]==(encoded if row[1]['content-encoding'] else payload)
                output.append(row)
            etag=request(accept='gzip')[1]['etag']
            for row in [request('/', 'gzip'),request('/plain.js','gzip'),request('/only.js','gzip'),
                        request('/only.js','identity'),request('/.private.css','gzip'),
                        request(accept='gzip',method='HEAD'), request(accept='gzip',extra={'Via':'1.1 example'}),
                        request(accept='gzip',extra={'Range':'bytes=1-7'}),
                        request(accept='gzip',extra={'If-None-Match':etag}),
                        request(accept='identity',extra={'If-None-Match':etag})]:
                output.append(row)
            def mixed(i):
                wants=i%2==0
                row=request(accept='gzip' if wants else 'identity')
                assert row[0]==200 and row[2]==(encoded if wants else payload)
            with ThreadPoolExecutor(max_workers=16) as workers:
                list(workers.map(mixed,range(96)))
            for path in ('/file','/negative','/zero','/epoch','/off','/missing'):
                row=request(path,extra={'Host':'other.test'})
                if path!='/zero':
                    output.append(row)
            return output

        with patch.dict(os.environ,env), running([args.barbican,*conf],addr):
            result=subprocess.run([args.barbican,'site','new','assets.test','--type','static','--https','off','--listen',f'127.0.0.1:{addr}',
                                   '--root',root,'--json',*conf],env=env,capture_output=True)
            assert result.returncode==0,result.stderr
            assert json.loads(result.stdout)['action']=='created'
            barbican=exercise()
        subprocess.run([args.nginx,*conf,'-t'],check=True,capture_output=True)
        with running([args.nginx,*conf,'-g','daemon off;'],addr):
            reference=exercise()
        for i,(ref,got) in enumerate(zip(reference,barbican,strict=True)):
            assert got==ref,(i,ref[:2],got[:2])
        print('Static site installation, gzip negotiation, caching, validators, byte ranges and concurrent representations matched nginx.')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for tool in ('barbican','nginx'):
        parser.add_argument('--'+tool,type=Path,required=True)
    run(parser.parse_args())

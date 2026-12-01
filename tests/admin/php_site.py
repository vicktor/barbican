"""Install a generated PHP site through the live journal and compare it with nginx."""
import argparse
from contextlib import ExitStack
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'compat'))
from php_fpm import pool, port
from tls_http import running


def exercise(args):
    with tempfile.TemporaryDirectory(dir='/tmp', prefix='bc-site-') as tmp, ExitStack() as stack:
        base = Path(tmp).resolve()
        socket = base / 'control'
        state = base / 'state'
        listen = port()
        common = ['-p', str(base) + '/', '-c', 'main.conf']
        env = dict(os.environ, BARBICAN_CONTROL_SOCKET=str(socket), BARBICAN_STATE_DIR=str(state))
        def cli(*argv, ok=True):
            result = subprocess.run([args.barbican, *argv, *common], env=env, capture_output=True)
            assert (result.returncode == 0) == ok, (argv, result.stdout, result.stderr)
            return json.loads(result.stdout) if ok else result.stderr

        for folder in ('sites-available', 'sites-enabled', 'logs', 'fallback', 'php root'):
            (base / folder).mkdir()
        (base / 'fallback/index.html').write_text('fallback')
        app = base / 'php root'
        (app / 'index.php').write_text("<?php echo $_SERVER['QUERY_STRING'].'|'.($_SERVER['PATH_INFO']??'').'|'.file_get_contents('php://input');")
        (app / 'secret.PHP').write_text('private source')
        main = f"""pid logs/service.pid; error_log stderr; events {{}} http {{ access_log off;
            server {{ listen 127.0.0.1:{listen}; server_name before.test; root fallback; }}
            include sites-enabled/*.conf;
        }}"""
        (base / 'main.conf').write_text(main)
        endpoint = base / 'php.sock'
        stack.enter_context(pool(args.php_fpm, base, str(endpoint), True))
        def new(name='php.test', address=None):
            return ['site', 'new', name, '--type', 'php', '--https', 'off', '--root', str(app),
                    '--listen', f'127.0.0.1:{listen}', '--php-fpm', 'unix:' + str(address or endpoint), '--json']
        available = base / 'sites-available/php.test.conf'
        link = base / 'sites-enabled/php.test.conf'
        args_new = new() + ['--aliases', 'www.php.test']
        unsafe = args_new.copy()
        unsafe[unsafe.index('--root')+1] = str(base)
        cli(*unsafe, ok=False)
        assert not state.exists()
        assert cli('site','list','--json') == []
        preview = cli(*args_new, '--dry-run')
        assert preview['action'] == 'would_create' and '+    root "' in preview['diff']
        assert not state.exists() and not available.exists() and not link.is_symlink()
        def request(host, url, method='GET', body=None):
            conn = HTTPConnection('127.0.0.1', listen, timeout=4)
            try:
                conn.request(method, url, body=body, headers={'Host':host})
                reply = conn.getresponse()
                return reply.status, reply.read()
            finally:
                conn.close()
        def check_app():
            assert request('php.test','/?v=one') == (200,b'v=one||')
            assert request('www.php.test','/index.php/somewhere?x=3','POST',b'payload') == (200,b'x=3|/somewhere|payload')
            assert request('php.test','/article?v=two') == (200,b'v=two||')
            assert request('php.test','/missing.php')[0] == 404
            assert request('php.test','/secret.PHP')[0] == 404
            assert request('before.test','/') == (200,b'fallback')
        web = [args.barbican,*common]
        from unittest.mock import patch
        with patch.dict(os.environ, env), running(web, listen):
            installed = cli(*args_new)
            assert installed['action'] == 'created' and installed['id']
            assert link.is_symlink() and link.resolve() == available
            row = {'name':'php.test', 'enabled':True, 'managed':True}
            assert cli('site','list','--json') == [row]
            assert cli('site','show','PHP.TEST','--json') == row
            assert cli(*args_new)['action'] == 'unchanged'
            assert len(list((state/'history').iterdir())) == 1
            check_app()
            cli(*new('broken.test', base/'unavailable'),ok=False)
            assert not (base/'sites-enabled/broken.test.conf').is_symlink()
            assert not (base/'sites-available/broken.test.conf').exists()
            check_app()
            (base/'sites-available/unmanaged.test.conf').write_text('# preserve this file\n')
            cli(*new('unmanaged.test'), ok=False)
            assert (base/'sites-available/unmanaged.test.conf').read_text() == '# preserve this file\n'
            assert cli('site','show','unmanaged.test','--json') == {
                'name':'unmanaged.test', 'enabled':False, 'managed':False}
            assert (base/'main.conf').read_text() == main
        nginx = [args.nginx,*common]
        subprocess.run([*nginx, '-t'], check=True, capture_output=True)
        with running([*nginx, '-g', 'daemon off;'],listen):
            check_app()
        with patch.dict(os.environ, env), running(web, listen):
            cli('rollback',installed['id'],'--json')
            assert not available.exists() and not link.is_symlink()
            assert request('php.test','/') == (200,b'fallback')
        print('PHP site creation, rollback, idempotence and nginx application comparison passed.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for tool in ('barbican','nginx','php-fpm'):
        parser.add_argument('--'+tool,required=True,type=Path)
    exercise(parser.parse_args())

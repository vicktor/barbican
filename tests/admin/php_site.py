"""Install a generated PHP site through the live journal and compare it with nginx."""
import argparse
from contextlib import ExitStack
from http.client import HTTPConnection
import json
import os
import shutil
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
        laravel = base / 'framework'
        if args.laravel_project:
            shutil.copytree(args.laravel_project, laravel, ignore=shutil.ignore_patterns('.git', '.env', 'node_modules'))
            (laravel / '.env').write_text("APP_ENV=testing\nAPP_DEBUG=false\n"
                "APP_KEY=base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
                "SESSION_DRIVER=array\nCACHE_STORE=array\nQUEUE_CONNECTION=sync\n")
            with (laravel / 'routes/web.php').open('a') as routes:
                routes.write("\n\\Illuminate\\Support\\Facades\\Route::get('/catalog/{id}', "
                             "fn (string $id) => response('item-'.$id.'|'.request()->query('q')));\n")
        else:
            (laravel / 'public').mkdir(parents=True)
            (laravel / 'public/index.php').write_text("<?php echo str_starts_with($_SERVER['REQUEST_URI'], "
                "'/catalog/42?') ? 'item-42|'.$_GET['q'] : 'home';")
        (laravel / 'public/asset.txt').write_text('public')
        (laravel / 'public/other.php').write_text("<?php echo 'unintended script';")
        (laravel / 'public/.private').write_text('hidden')
        app = base / 'php root'
        (app / 'index.php').write_text("<?php echo $_SERVER['QUERY_STRING'].'|'.($_SERVER['PATH_INFO']??'').'|'.file_get_contents('php://input');")
        (app / 'uploads').mkdir()
        (app / 'uploads/card.php').write_text("<?php header('X-Powered-By: PHP fixture'); echo 'card';")
        (app / 'uploads/card.txt').write_text('image metadata')
        (app / 'policy.php').write_text("<?php header('X-Powered-By: PHP fixture'); header('X-Pool: test'); echo 'policy';")
        (app / 'secret.PHP').write_text('private source')
        main = f"""pid logs/service.pid; error_log stderr; events {{}} http {{ access_log off; fastcgi_hide_header X-Pool;
            server {{ listen 127.0.0.1:{listen}; server_name before.test; root fallback; }}
            include sites-enabled/*.conf;
        }}"""
        (base / 'main.conf').write_text(main)
        endpoint = base / 'php.sock'
        stack.enter_context(pool(args.php_fpm, base, str(endpoint), True))
        def new(name='php.test', address=None):
            return ['site', 'new', name, '--type', 'php', '--https', 'off', '--root', str(app),
                    '--listen', f'127.0.0.1:{listen}', '--php-fpm', 'unix:' + str(address or endpoint), '--json']
        framework = new('framework.test')
        framework[framework.index('--type') + 1] = 'laravel'
        framework[framework.index('--root') + 1] = str(laravel)
        framework[framework.index('--php-fpm') + 1] = str(endpoint)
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
        def request(host, url, method='GET', body=None, fields=False):
            conn = HTTPConnection('127.0.0.1', listen, timeout=4)
            try:
                conn.request(method, url, body=body, headers={'Host':host})
                reply = conn.getresponse()
                payload = reply.read()
                if fields:
                    return reply.headers
                return reply.status, payload
            finally:
                conn.close()
        def check_app():
            assert request('php.test','/?v=one') == (200,b'v=one||')
            assert request('www.php.test','/index.php/somewhere?x=3','POST',b'payload') == (200,b'x=3|/somewhere|payload')
            assert request('php.test','/article?v=two') == (200,b'v=two||')
            assert request('php.test','/missing.php')[0] == 404
            assert request('php.test','/secret.PHP')[0] == 404
            assert request('before.test','/') == (200,b'fallback')
            assert request('framework.test','/catalog/42?q=green') == (200,b'item-42|green')
            assert request('framework.test','/asset.txt') == (200,b'public')
            for path in ('/other.php','/.private','/.env'):
                assert request('framework.test',path)[0] == 404, path
        def check_php_policy(active):
            fields = request('php.test', '/policy.php', fields=True)
            assert fields.get_all('X-Powered-By', []) == ([] if active else ['PHP fixture'])
            assert fields.get('X-Pool') is None
            for url in ('/uploads/card.php', '/uploads/card.php/info'):
                assert request('www.php.test', url)[0] == (403 if active else 200)
            assert request('php.test', '/uploads/card.txt') == (200, b'image metadata')
            assert request('php.test', '/policy.php/valid')[0] == 200
            assert request('php.test', '/missing.php/info')[0] == 404

        def secure_php(*flags, ok=True):
            return cli('secure', 'php.test', *flags, '--json', ok=ok)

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
            assert cli(*framework)['action'] == 'created'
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
            check_php_policy(False)
            pristine = available.read_bytes()
            guard = b'try_files $fastcgi_script_name =404;'
            assert guard in pristine
            available.write_bytes(pristine.replace(guard, b''))
            secure_php('--only', 'php', '--dry-run', ok=False)
            available.write_bytes(pristine)
            assert secure_php('--only', 'php', '--dry-run')['action'] == 'would_secure'
            assert available.read_bytes() == pristine
            assert secure_php('--only', 'php', '--yes')['action'] == 'secured'
            assert secure_php('--only', 'php', '--yes')['action'] == 'unchanged'
            check_php_policy(True)
            framework_site = base / 'sites-available/framework.test.conf'
            framework_before = framework_site.read_bytes()
            assert cli('secure', 'framework.test', '--only', 'php', '--yes', '--json')['action'] == 'secured'
            check_app()
        nginx = [args.nginx,*common]
        subprocess.run([*nginx, '-t'], check=True, capture_output=True)
        with running([*nginx, '-g', 'daemon off;'],listen):
            check_app()
            check_php_policy(True)
        with patch.dict(os.environ, env), running(web, listen):
            secure_php('--only', 'methods', '--allow-methods', 'GET,HEAD,POST', '--yes')
            other = available.read_bytes()
            assert secure_php('--only', 'php', '--yes')['action'] == 'unchanged'
            assert secure_php('--undo', 'php', '--yes')['action'] == 'undone'
            assert b'# barbican:begin secure methods v1' in available.read_bytes()
            assert other != available.read_bytes()
            check_php_policy(False)
            secure_php('--undo', 'methods', '--yes')
            assert available.read_bytes() == pristine
            cli('secure', 'framework.test', '--undo', 'php', '--yes', '--json')
            assert framework_site.read_bytes() == framework_before
            def change(op, *flags, ok=True):
                return cli('site',op,'php.test','--json',*flags,ok=ok)
            import site_edit
            site_edit.exercise(base, env, cli, available, request)
            original = available.read_bytes()
            assert change('disable','--dry-run')['action']=='would_disable' and link.is_symlink()
            disabled=change('disable')
            assert disabled['action']=='disabled' and available.read_bytes()==original and not link.is_symlink()
            assert change('disable')['action']=='unchanged' and request('php.test','/')==(200,b'fallback')
            cli('rollback',disabled['id'],'--json')
            check_app()
            change('disable')
            enabled=change('enable')
            assert enabled['action']=='enabled'
            check_app()
            cli('rollback',enabled['id'],'--json')
            assert not link.is_symlink()
            change('enable')
            available.write_bytes(original+b'# unmanaged tail\n')
            change('remove',ok=False)
            assert available.read_bytes()==original+b'# unmanaged tail\n' and link.is_symlink()
            available.write_bytes(original)
            removed=change('remove')
            assert removed['action']=='removed' and not available.exists() and not link.is_symlink()
            assert change('remove')['action']=='unchanged'
            cli('rollback',removed['id'],'--json')
            assert available.read_bytes()==original and link.is_symlink()
            check_app()
            # A healthy HTTP route alone cannot activate a broken TLS identity.
            change('disable')
            secure_port=port()
            cert,key=base/'site.pem',base/'site.key'
            def identity(sans):
                subprocess.run(['openssl','req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256',
                                '-nodes','-days','1','-subj','/CN=php.test','-addext',f'subjectAltName={sans}',
                                '-keyout',key,'-out',cert],check=True,capture_output=True)
            identity('DNS:php.test')
            tls=(f'server {{\n    listen 127.0.0.1:{secure_port} ssl;\n'
                 f'    ssl_certificate "{cert}";\n    ssl_certificate_key "{key}";').encode()
            available.write_bytes(original.replace(b'server {',tls,1))
            change('enable',ok=False)
            assert not link.is_symlink()
            identity('DNS:php.test,DNS:www.php.test')
            assert change('enable')['action']=='enabled'
            check_app()
            change('disable')
            available.write_bytes(original)
            change('enable')
            cli('rollback',installed['id'],'--json')
            assert not available.exists() and not link.is_symlink()
            assert request('php.test','/') == (200,b'fallback')
        print('PHP site creation, rollback, idempotence and nginx application comparison passed.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for tool in ('barbican','nginx','php-fpm'):
        parser.add_argument('--'+tool,required=True,type=Path)
    parser.add_argument('--laravel-project', type=Path, help='also run a disposable copy of a Composer-installed Laravel application')
    exercise(parser.parse_args())

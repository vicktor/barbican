"""Install a WordPress site and compare login rate accounting and PHP boundaries against nginx."""
import argparse
from contextlib import ExitStack
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'compat'))
from php_fpm import pool, port
from tls_http import running


def install_wordpress(source, root, base):
    shutil.copytree(source, root)
    content=root/'wp-content'
    shutil.copyfile(content/'plugins/sqlite-database-integration/db.copy', content/'db.php')
    (content/'mu-plugins').mkdir(exist_ok=True)
    (content/'mu-plugins/test-offline.php').write_text("<?php add_filter('pre_wp_mail','__return_true');")
    config="""<?php
define('DB_NAME','wordpress'); define('DB_USER',''); define('DB_PASSWORD',''); define('DB_HOST','localhost');
define('DB_CHARSET','utf8mb4'); define('DB_COLLATE','');
define('DB_PATH',dirname(__DIR__).'/wp-fixture.sqlite');
define('WP_HOME','http://blog.test'); define('WP_SITEURL','http://blog.test');
define('DISABLE_WP_CRON',true); define('WP_HTTP_BLOCK_EXTERNAL',true);
define('WP_AUTO_UPDATE_CORE',false); define('AUTOMATIC_UPDATER_DISABLED',true);
define('WP_DEBUG_DISPLAY',false);
$table_prefix='wp_'; define('ABSPATH',__DIR__.'/'); require ABSPATH.'wp-settings.php';
"""
    (root/'wp-config.php').write_text(config)
    bootstrap=base/'install.php'
    bootstrap.write_text("""<?php
define('WP_INSTALLING',true);
$_SERVER['HTTP_HOST']='blog.test'; $_SERVER['REQUEST_URI']='/'; $_SERVER['SERVER_PROTOCOL']='HTTP/1.1';
require __DIR__.'/wordpress/wp-load.php'; require ABSPATH.'wp-admin/includes/upgrade.php';
wp_install('Barbican test journal','testuser','test@example.invalid',false,'',bin2hex(random_bytes(24)));
""")
    subprocess.run(['php',bootstrap],check=True,capture_output=True,timeout=45)


def run(args):
    with tempfile.TemporaryDirectory(dir='/tmp',prefix='bc-wp-') as tmp, ExitStack() as stack:
        base=Path(tmp).resolve()
        addr=port()
        for d in ('sites-available','sites-enabled','logs','fallback'):
            (base/d).mkdir()
        root=base/'wordpress'
        if args.wordpress:
            install_wordpress(args.wordpress,root,base)
        else:
            root.mkdir()
            (root/'index.php').write_text("<?php echo 'Barbican test journal';")
            (root/'wp-login.php').write_text("<?php echo 'user_login';")
            (root/'xmlrpc.php').write_text("<?php echo 'disabled';")
            (root/'wp-config.php').write_text("<?php echo 'private';")
        (root/'wp-content/uploads').mkdir(parents=True,exist_ok=True)
        (root/'wp-content/uploads/test.php').write_text("<?php echo 'disabled';")
        (root/'wp-content/uploads/test.txt').write_text('media')
        mark=base/'generation.conf'
        def generation(s): mark.write_text(f'location = /generation {{ return 200 {s}; }}')
        generation('first')
        (base/'main.conf').write_text(f'pid logs/server.pid; error_log stderr; events {{}} http {{ access_log off; '
            f'set_real_ip_from 127.0.0.1; real_ip_header X-Real-IP; server {{ listen 127.0.0.1:{addr}; '
            'server_name default.test; root fallback; include generation.conf; } include sites-enabled/*.conf; }')
        conf=['-p',str(base)+'/', '-c','main.conf']
        env=dict(os.environ,BARBICAN_STATE_DIR=str(base/'state'), BARBICAN_CONTROL_SOCKET=str(base/'ctl'))
        stack.enter_context(patch.dict(os.environ,env))
        path=base/'fpm.sock'
        stack.enter_context(pool(args.php_fpm,base,str(path),True))
        def req(path,host='blog.test',ip='192.0.2.1'):
            conn=HTTPConnection('127.0.0.1',addr,timeout=6)
            try:
                conn.request('GET',path,headers={'Host':host,'X-Real-IP':ip})
                response=conn.getresponse()
                return response.status,response.read()
            finally:
                conn.close()
        def exercise(binary):
            status,body=req('/')
            assert status==200 and b'Barbican test journal' in body,(status,body[:300])
            assert req('/wp-content/uploads/test.txt')==(200,b'media')
            for path in ('/xmlrpc.php','/xmlrpc.php/extra','/wp-config.php','/wp-content/uploads/test.php','/wp-content/uploads/test.php/path'):
                assert req(path)[0]==403,path
            for i in range(3):
                status,body=req('/wp-login.php')
                assert status==200 and b'user_login' in body,(i,status,body[:300])
            assert req('/wp-login.php')[0]==503
            assert req('/wp-login.php',ip='192.0.2.2')[0]==200
            generation('second')
            subprocess.run([binary,*conf,'-s','reload'],check=True,capture_output=True)
            for _ in range(100):
                if req('/generation','default.test')==(200,b'second'): break
                time.sleep(.025)
            else: raise AssertionError('reload did not activate')
            assert req('/wp-login.php')[0]==503 and req('/wp-content/uploads/test.txt')==(200,b'media')
        create=[args.barbican,'site','new','blog.test','--type','wordpress','--https','off','--listen',f'127.0.0.1:{addr}',
                '--root',root,'--php-fpm',path,'--json',*conf]
        with running([args.barbican,*conf],addr):
            r=subprocess.run(create,capture_output=True)
            assert r.returncode==0,r.stderr
            assert json.loads(r.stdout)['action']=='created'
            site = base/'sites-available/blog.test.conf'
            original = site.read_bytes()
            secure = [args.barbican, 'secure', 'blog.test', *conf, '--json', '--yes']
            subprocess.run([*secure, '--only', 'php'], check=True, capture_output=True)
            assert site.read_bytes().count(b'fastcgi_hide_header X-Powered-By;') == 2
            exercise(args.barbican)
        generation('first')
        check=subprocess.run([args.nginx,*conf,'-t'],capture_output=True)
        assert check.returncode==0,check.stderr
        with running([args.nginx,*conf,'-g','daemon off;'],addr):
            exercise(args.nginx)
        with running([args.barbican,*conf],addr):
            subprocess.run([*secure, '--undo', 'php'], check=True, capture_output=True)
            assert site.read_bytes() == original
        print('WordPress site matched nginx for media, protected paths, per-client login bursts and reload continuity.')
        if args.wordpress: print('The real WordPress installation served its homepage and login through both daemons.')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for tool in ('barbican','nginx','php-fpm','wordpress'):
        parser.add_argument('--'+tool,type=Path,required=tool!='wordpress')
    run(parser.parse_args())

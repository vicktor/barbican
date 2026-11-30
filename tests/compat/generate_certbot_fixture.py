"""Generate a test snapshot offline with certbot-nginx==5.1.0's config editor."""
from contextlib import chdir
from importlib.resources import files
from pathlib import Path
from types import SimpleNamespace
import tempfile
import sys
from certbot_nginx._internal.configurator import NginxConfigurator
from certbot_nginx._internal.parser import NginxParser

seed = '''pid logs/nginx.pid;
error_log stderr;
events { worker_connections 64; }
http {
    access_log off;
    server {
        listen 8080;
        server_name cert.example.test;
        root /var/www/cert;
        location / { try_files $uri $uri/ =404; }
    }
}
'''
with tempfile.TemporaryDirectory() as temp, chdir(temp):
    root = Path(temp)
    tls_options = files('certbot_nginx._internal').joinpath('tls_configs/options-ssl-nginx.conf')
    (root / 'options-ssl-nginx.conf').write_bytes(tls_options.read_bytes())
    conf = root / 'nginx.conf'
    conf.write_text(seed)
    # Only the config-editing half of the installer is exercised. The normal
    # constructor sets up system recovery and is unnecessary for this fixture.
    installer = NginxConfigurator.__new__(NginxConfigurator)
    installer.config = SimpleNamespace(https_port=8443, http01_port=8080, config_dir='')
    installer.save_notes = ''
    installer.parser = NginxParser(str(root))
    vhost, = installer.parser.get_vhosts()
    installer._make_server_ssl(vhost, 'certs/privkey.pem', 'certs/fullchain.pem')
    vhost, = installer.parser.get_vhosts()
    installer._deploy_cert(vhost, 'certs/cert.pem', 'certs/privkey.pem', 'certs/chain.pem', 'certs/fullchain.pem')
    installer._enable_redirect_single('cert.example.test', vhost)
    installer.parser.filedump(ext='')
    sys.stdout.buffer.write(conf.read_bytes())

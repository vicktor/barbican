#!/usr/bin/env python3
"""Compare real nginx -t/-T with Barbican syntax/loading in explicit lenient mode.

This harness never starts either server or claims runtime directive compatibility.
Reference TLS fixture setup uses the openssl command, not a Barbican dependency.
"""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]


def run(binary, path, prefix, *, dump=False, barbican=False):
    args = [str(binary), '-T' if dump else '-t', '-p', str(prefix) + '/', '-c', str(path)]
    if barbican:
        args += ['-g', 'barbican_compat lenient;']
    return subprocess.run(args, capture_output=True, timeout=15)


def location(stderr):
    for line in stderr.decode('utf-8', errors='replace').splitlines():
        if '[emerg]' in line:
            match = re.search(r' in (.*?):(\d+)(?::\d+)?(?:\s|$)', line)
            if match:
                return match.group(1), int(match.group(2))
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--nginx', default=os.environ.get('NGINX', 'nginx'))
    parser.add_argument('--barbican', default=str(ROOT / 'target/debug/barbican'))
    options = parser.parse_args()
    nginx = shutil.which(options.nginx)
    barbican = shutil.which(options.barbican)
    if not nginx or not barbican:
        raise SystemExit('Both nginx and a built barbican binary are required; nothing is skipped.')
    results = []
    with tempfile.TemporaryDirectory(prefix='barbican-differential-') as directory:
        prefix = Path(directory)
        (prefix / 'logs').mkdir()
        accepted = [
            b'events {}\n',
            b'# comment\nenv SIMPLE; events { worker_connections 32; }\n',
            b'env "A"; env \'B\'; events {}\n',
            b'env A#B; env C}D; events {}\n',
            b'env A\\ B; env "x\\n\\t\\r\\\\\\\""; events {}\n',
            b'env "line\none"; events {}\n',
            b'env ${VALUE}; events {}\n',
            b'# invalid byte \xff\nevents {}\n',
        ]
        rejected = [
            b';', b'{', b'}', b'events {\n', b'env A\n',
            b'env "A"B;\nevents {}', b"env 'A'#comment\n; events {}",
            b'env A }', b'events {}\n}\n', b'env "unterminated',
            b'env \\', b'events {\n;\n}',
        ]
        for index, content in enumerate(accepted + rejected):
            expected = index < len(accepted)
            path = prefix / 'nginx.conf'
            path.write_bytes(content)
            reference = run(nginx, path, prefix)
            candidate = run(barbican, path, prefix, barbican=True)
            if (reference.returncode == 0) != expected or (candidate.returncode == 0) != expected:
                raise AssertionError(f'case {index}, expected success={expected}\nnginx: {reference.stderr!r}\nbarbican: {candidate.stderr!r}')
            if not expected:
                assert location(reference.stderr) is not None, reference.stderr
                assert location(reference.stderr) == location(candidate.stderr), (reference.stderr, candidate.stderr)
            results.append({'case': f'syntax-{index:02}', 'outcome': 'accepted' if expected else 'matching rejection location'})

        # Same tree, include ordering, duplicate include handling and exact -T bytes.
        config_dir = prefix / 'conf'
        sites = config_dir / 'sites'
        sites.mkdir(parents=True)
        main_file = config_dir / 'nginx.conf'
        main_file.write_bytes(b'include sites/*.conf; include shared.conf; include absent/*.conf; events {}\n')
        (sites / 'b.conf').write_bytes(b'env B;\n')
        (sites / 'a.conf').write_bytes(b'include shared.conf; env A;\n')
        (sites / '.hidden.conf').write_bytes(b'not_a_valid_directive;\n')
        (config_dir / 'shared.conf').write_bytes(b'env SHARED;\n')
        reference = run(nginx, main_file, prefix, dump=True)
        candidate = run(barbican, main_file, prefix, dump=True, barbican=True)
        assert reference.returncode == candidate.returncode == 0, (reference.stderr, candidate.stderr)
        assert reference.stdout == candidate.stdout, (reference.stdout, candidate.stdout)
        results.append({'case': 'include-order-prefix-and-dump', 'outcome': 'byte-identical -T output'})

        (config_dir / 'shared.conf').write_bytes(b'# malformed included file\n}\n')
        reference = run(nginx, main_file, prefix)
        candidate = run(barbican, main_file, prefix, barbican=True)
        assert reference.returncode == candidate.returncode == 1
        assert location(reference.stderr) == location(candidate.stderr)
        results.append({'case': 'included-error', 'outcome': 'matching included filename and line'})

        # Portable corpus: both tools receive the exact same copied config files.
        corpus = prefix / 'corpus'
        shutil.copytree(ROOT / 'tests/configs', corpus, symlinks=True)
        certs = corpus / 'certbot/certs'
        certs.mkdir()
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                        '-subj', '/CN=cert.example.test', '-days', '1',
                        '-keyout', str(certs / 'privkey.pem'), '-out', str(certs / 'fullchain.pem')],
                       check=True, capture_output=True, timeout=30)
        for case in (corpus / 'cases.txt').read_text().splitlines():
            path = corpus / case
            reference = run(nginx, path, prefix)
            candidate = run(barbican, path, prefix, barbican=True)
            assert reference.returncode == candidate.returncode == 0, (case, reference.stderr, candidate.stderr)
            results.append({'case': case, 'outcome': 'both accept (Barbican explicit lenient mode)'})
    print(json.dumps({'reference': subprocess.run([nginx, '-v'], capture_output=True, check=True).stderr.decode().strip(),
                      'passed': len(results), 'results': results}, indent=2))


if __name__ == '__main__':
    main()

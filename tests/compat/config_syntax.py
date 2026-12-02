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
import sys
import tempfile

from config_includes import check_includes

ROOT = Path(__file__).resolve().parents[2]


def run(binary, path, prefix, *, dump=False, lenient=False):
    args = [str(binary), '-T' if dump else '-t', '-p', str(prefix) + '/', '-c', str(path)]
    if lenient:
        args += ['-g', 'barbican_compat lenient;']
    return subprocess.run(args, capture_output=True, timeout=15)


def diagnostic(stderr):
    for line in stderr.split(b'\n'):
        match = re.search(rb'\[emerg\] (.+) in (.+?):(\d+)(?::\d+)?$', line)
        if match:
            message, path, line_number = match.groups()
            # Prefer the filename and line over an optional byte-column suffix.
            return message, path, int(line_number)
    raise AssertionError(f'expected a located emergency diagnostic in {stderr!r}')


def check_syntax(nginx, barbican, prefix):
    path = prefix / 'nginx.conf'
    accepted = {
        'empty-events': b'events {}\n',
        'comment': b'# comment\nenv SIMPLE; events { worker_connections 32; }\n',
        'quoted-words': b'env "A"; env \'B\'; events {}\n',
        'embedded-punctuation': b'env A#B; env C}D; events {}\n',
        'decoded-escapes': br'env A\ B; env "x\n\t\r\\\""; events {}',
        'multiline-quote': b'env "line\none"; events {}\n',
        'variable': b'env ${VALUE}; events {}\n',
        'raw-comment': b'# invalid byte \xff\nevents {}\n',
        'raw-word': b'env KEY=\xff; events {}',
        'escaped-delimiters': br'env a\;b; env c\{d; env \#hash; events {}',
        'escaped-line-feed': b'env a\\\nb; events {}',
        'unquoted-limit': b'env ' + b'x' * 4095 + b'; events {}',
        'quoted-limit': b'env "' + b'x' * 4094 + b'"; events {}',
        'comment-limit': b'#' + b'x' * 4094 + b'\nevents {}',
        'long-whitespace': b' ' * 8192 + b'events {}',
        'zero-workers': b'worker_processes 0; events {}',
        'max-workers': f'worker_processes {sys.maxsize}; events {{}}'.encode(),
    }
    rejected = {
        'stray-semicolon': b';',
        'stray-open': b'{',
        'stray-close': b'}',
        'open-at-eof': b'events {\n',
        'word-at-eof': b'env A\n',
        'word-after-quote': b'env "A"B;\nevents {}',
        'hash-after-quote': b"env 'A'#comment\n; events {}",
        'close-with-pending-word': b'env A }',
        'close-after-block': b'events {}\n}\n',
        'quoted-eof': b'env "unterminated',
        'escape-eof': b'env \\',
        'stray-nested-semicolon': b'events {\n;\n}',
        'semicolon-before-later-quote': b';\nenv "unfinished',
        'close-before-later-escape': b'}\nenv \\',
        'empty-block-before-later-quote': b'events {\n{\nenv "unfinished',
        'nested-comments-at-eof': b'events {\n#comment at EOF',
        'pending-argument-before-comment': b'env A #comment at EOF',
        'backslash-after-quote': br'env "x"\;',
        'quoted-limit-at-eof': b'env "' + b'x' * 4096,
        'unquoted-limit-at-eof': b'env ' + b'x' * 4096,
        'parameter-too-long': b'env ' + b'x' * 4096 + b'; events {}',
        'quoted-parameter-too-long': b'env "' + b'x' * 4095 + b'"; events {}',
        'unterminated-quote-too-long': b'env\n\"' + b'\na' * 2049,
        'comment-too-long': b'events {}\n#' + b'x' * 4096 + b'\n',
        'processes-in-events': b'events {\nworker_processes 1;\n}',
        'connections-in-main': b'worker_connections 128; events {}',
        'missing-process-count': b'worker_processes; events {}',
        'extra-process-argument': b'worker_processes\n1 2; events {}',
        'worker-block': b'worker_processes 2\n{\n} events {}',
        'duplicate-workers': b'worker_processes 1;\nworker_processes 2; events {}',
        'duplicate-connections': b'events { worker_connections 128;\nworker_connections 64; }',
        'worker-overflow': f'worker_processes {sys.maxsize + 1}; events {{}}'.encode(),
    }

    results = []
    for name, content in (accepted | rejected).items():
        expected = 0 if name in accepted else 1
        path.write_bytes(content)
        reference = run(nginx, path, prefix)
        candidate = run(barbican, path, prefix, lenient=True)
        assert reference.returncode == candidate.returncode == expected, (
            name, reference.stderr, candidate.stderr)
        assert reference.stdout == candidate.stdout == b'', (
            name, reference.stdout, candidate.stdout)
        if expected == 0:
            outcome = 'both accept, empty stdout'
        else:
            ref_message, ref_file, ref_line = diagnostic(reference.stderr)
            message, filename, line = diagnostic(candidate.stderr)
            assert (ref_file, ref_line) == (filename, line), (name, reference.stderr, candidate.stderr)
            assert filename == os.fsencode(path), (name, filename)
            if ref_message.startswith(b'too long parameter "'):
                # nginx includes the first ten argument bytes; Barbican redacts arguments.
                assert message == b'too long parameter', (name, message)
                outcome = 'matching location and error category, argument redacted'
            else:
                assert ref_message == message, (name, ref_message, message)
                outcome = 'matching diagnostic message, filename and line, empty stdout'
        results.append({'case': name, 'outcome': outcome})
    return results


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
        results.extend(check_syntax(nginx, barbican, prefix))
        results.extend(check_includes(nginx, barbican, prefix))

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
        candidate = run(barbican, main_file, prefix, dump=True, lenient=True)
        assert reference.returncode == candidate.returncode == 0, (reference.stderr, candidate.stderr)
        assert reference.stdout == candidate.stdout, (reference.stdout, candidate.stdout)
        results.append({'case': 'include-order-prefix-and-dump', 'outcome': 'byte-identical -T output'})

        (config_dir / 'shared.conf').write_bytes(b'# malformed included file\n}\n')
        reference = run(nginx, main_file, prefix)
        candidate = run(barbican, main_file, prefix, lenient=True)
        assert reference.returncode == candidate.returncode == 1
        assert diagnostic(reference.stderr) == diagnostic(candidate.stderr)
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
        port_only = {'fastapi/nginx.conf', 'websocket/nginx.conf', 'wordpress/nginx.conf', 'laravel/nginx.conf'}
        for case in (corpus / 'cases.txt').read_text().splitlines():
            path = corpus / case
            reference = run(nginx, path, prefix)
            candidate = run(barbican, path, prefix, lenient=True)
            assert reference.returncode == candidate.returncode == 0, (case, reference.stderr, candidate.stderr)
            assert reference.stdout == candidate.stdout == b'', case
            assert b'[notice] syntax/loading check only' in candidate.stderr, (case, candidate.stderr)
            results.append({'case': case, 'outcome': 'both accept (Barbican explicit lenient mode)'})
            strict = run(barbican, path, prefix)
            assert (strict.returncode, strict.stdout) == (1, b''), (case, strict.stderr)
            message, filename, line = diagnostic(strict.stderr)
            if case == 'certbot/nginx.conf':
                assert message.startswith(b'"ssl_ciphers": use an explicit colon-separated list of supported ECDHE'), message
            elif case == 'stream/nginx.conf':
                assert message.startswith(b'"listen": specify a numeric loopback IP and a nonzero port'), message
                assert b'listen 8443;' in path.read_bytes().splitlines()[line - 1]
            elif case in port_only:
                assert message.startswith(b'"listen": use a numeric loopback IP and an explicit port'), message
                assert b'retain nginx for other configurations' in message, message
            else:
                assert b'unsupported directive semantics' in message and b'retain nginx for serving' in message, (
                    case, message)
            reported_path = Path(os.fsdecode(filename)).resolve()
            assert reported_path.is_relative_to(corpus.resolve()) and reported_path.is_file(), (case, filename)
            assert 1 <= line <= len(reported_path.read_bytes().splitlines()), (case, filename, line)
            if case == 'certbot/nginx.conf':
                assert b'DHE-RSA-AES128-GCM-SHA256' in reported_path.read_bytes().splitlines()[line - 1]
            if case in port_only:
                assert b'listen 8080;' in reported_path.read_bytes().splitlines()[line - 1]
            if case == 'fastapi/nginx.conf':
                # Unix groups can serve FastCGI. HTTP proxy groups still require TCP peers.
                local = path.with_name('loopback.conf')
                local.write_bytes(path.read_bytes().replace(b'listen 8080;', b'listen 127.0.0.1:8080; root .;'))
                assert run(nginx, local, prefix).returncode == 0
                rejected = run(barbican, local, prefix)
                assert rejected.returncode == 1
                reason, source, number = diagnostic(rejected.stderr)
                assert Path(os.fsdecode(source)).resolve() == local.resolve()
                assert reason.startswith(b'"proxy_pass":') and b'numeric IP' in reason, reason
                assert b'proxy_pass http://app;' in local.read_bytes().splitlines()[number - 1]
            results.append({'case': f'{case} (strict)', 'outcome': 'unsupported semantics rejected with location and alternative'})
    print(json.dumps({'reference': subprocess.run([nginx, '-v'], capture_output=True, check=True).stderr.decode().strip(),
                      'passed': len(results), 'results': results}, indent=2))


if __name__ == '__main__':
    main()

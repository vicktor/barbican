"""nginx differential probes for command-line inputs, glob expansion and raw dumps."""
import errno
import os
import subprocess


def check_includes(nginx, barbican, prefix):
    config = prefix / 'include-probes'
    config.mkdir()
    main = config / 'main.conf'
    results = []

    def compare(name, *, globals_=b'', expected_error=None):
        outputs = []
        for binary, extra in [(nginx, b''), (barbican, b'barbican_compat lenient; ')]:
            args = [binary, '-T', '-p', str(prefix) + '/', '-c', main]
            if globals_ or extra:
                args.extend(['-g', extra + globals_])
            outputs.append(subprocess.run(args, capture_output=True, timeout=15))
        reference, candidate = outputs
        expected_code = 1 if expected_error else 0
        assert reference.returncode == candidate.returncode == expected_code, (
            name, reference.stderr, candidate.stderr)
        assert reference.stdout == candidate.stdout, (name, reference.stdout, candidate.stdout)
        if expected_error:
            assert not reference.stdout
            assert all(expected_error in run.stderr for run in outputs), (
                name, reference.stderr, candidate.stderr)
        outcome = 'matching rejection and empty stdout' if expected_error else 'byte-identical -T output'
        results.append({'case': name, 'outcome': outcome})

    (config / 'global').mkdir()
    (config / 'global' / 'settings.conf').write_bytes(b'include shared.conf; events {}\n')
    (config / 'shared.conf').write_bytes(b'# shared \xff\r\nenv SHARED;\n')
    main.write_bytes(b'include shared.conf; env MAIN;\n')
    compare('global-include-before-main', globals_=b'include global/*.conf;')
    main.write_bytes(b'include ./shared.conf; include shared.conf; events {}\n')
    compare('dump-distinct-spellings', globals_=b'include shared.conf;')

    # Use a malformed main file to check which input caused the reported error.
    main.write_bytes(b'}\n')
    compare('global-missing-before-main', globals_=b'include missing.conf;',
            expected_error=b'missing.conf')
    compare('global-direct-block-before-main', globals_=b'events {}',
            expected_error=b'block directives are not supported in -g option')
    compare('global-incomplete-block', globals_=b'events { "unfinished',
            expected_error=b'block directives are not supported in -g option')
    compare('global-partial-directive', globals_=b'env "unfinished',
            expected_error=b'unexpected end of parameter, expecting ";"')
    (config / 'broken.conf').write_bytes(b'# included\n}\n')
    compare('global-included-syntax-error', globals_=b'include broken.conf;',
            expected_error=os.fsencode(config / 'broken.conf') + b':2')
    compare('global-include-before-later-lex-error', globals_=b'include broken.conf; "',
            expected_error=os.fsencode(config / 'broken.conf') + b':2')
    for name, contents in [
        ('include-before-later-lex-error', b'include broken.conf; "'),
        ('include-before-later-block-error', b'events { include broken.conf; } }'),
    ]:
        main.write_bytes(contents)
        compare(name, expected_error=os.fsencode(config / 'broken.conf') + b':2')
    main.write_bytes(b'include\nmissing.conf\n;\n"')
    compare('include-missing-reports-terminator', expected_error=os.fsencode(main) + b':3')
    main.write_bytes(b'include first\nsecond;\n"')
    compare('include-arity-before-later-lex-error',
            expected_error=b'invalid number of arguments in "include" directive')
    main.write_bytes(b'include self.conf\n{\n"')
    compare('include-invalid-block-before-body-error',
            expected_error=b'directive "include" is not terminated by ";"')

    fixtures = config / 'parts'
    fixtures.mkdir()
    for name in ['7.conf', 'a.conf', 'b.conf', '.dot.conf', '*star.conf', '?literal.conf',
                 '[ab.conf', '[literal].conf', 'é.conf']:
        (fixtures / name).write_bytes(b'# fixture\n')
    (fixtures / 'nested').mkdir()
    (fixtures / 'nested' / 'inner.conf').write_bytes(b'# nested fixture\n')
    cases = [
        ('byte-question-mark', b'?.conf'),
        ('bracket-range', b'[a-b].conf'),
        ('bracket-digit-class', b'[[:digit:]].conf'),
        ('bracket-alpha-class', b'[[:alpha:]].conf'),
        ('leading-dot', b'.*.conf'),
        ('escaped-star', br'\*star.conf'),
        ('escaped-question', br'\?literal.conf'),
        ('escaped-bracket', br'\[literal].conf'),
        ('unclosed-class', b'[ab.conf'),
        ('reversed-range', b'[z-a].conf'),
        ('repeated-star', b'**.conf'),
        ('wildcard-directory', b'*/inner.conf'),
        ('non-utf8-pattern', b'\xff*.conf'),
    ]
    # Some filesystems reject undecodable names even when accessed by raw bytes.
    try:
        with open(os.path.join(os.fsencode(fixtures), b'\xff.conf'), 'wb') as raw:
            raw.write(b'# raw filename\n')
    except OSError as exc:
        if exc.errno != errno.EILSEQ:
            raise
    else:
        cases.append(('non-utf8-dump-header', b'*.conf'))
    for name, pattern in cases:
        main.write_bytes(b'include parts/' + pattern + b'; events {}\n')
        compare('glob-' + name)
    return results

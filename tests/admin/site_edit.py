"""Verify editor preview, live reload, failed edits, concurrent writers and rollback."""
from pathlib import Path
import sys


def exercise(base, env, cli, available, request):
    original = available.read_bytes()
    prefix, suffix = b'# operator prefix\n', b'# operator tail\n'
    baseline = prefix + original + suffix
    available.write_bytes(baseline)
    name = 'php.test'
    editor = base / 'test editor'
    env['EDITOR'] = str(editor)
    edit = ['site', 'edit', name, '--json']
    def script(body):
        editor.write_text('#!' + sys.executable + '\nfrom pathlib import Path\nimport sys\n'
                          'path = Path(sys.argv[1])\n' + body + '\n')
        editor.chmod(0o700)

    (base / 'edited.inc').write_text('location = /edited { return 200 edited; }\n')
    script('assert path.stat().st_mode & 0o777 == 0o600\n'
           'assert path.parent.stat().st_mode & 0o777 == 0o700\n'
           'assert "operator" not in path.read_text()\n'
           'path.write_text(path.read_text().replace("server {", "server {\\n    include edited.inc;", 1))')
    assert cli('site','show',name,'--json')['managed']
    preview = cli(*edit, '--dry-run')
    assert preview['action']=='would_edit' and '+    include edited.inc;' in preview['diff']
    assert 'operator' not in preview['diff'] and available.read_bytes()==baseline
    tx = cli(*edit)['id']
    assert request(name, '/edited') == (200, b'edited')
    assert available.read_bytes().startswith(prefix) and available.read_bytes().endswith(suffix)
    script('pass')
    assert cli(*edit)['action']=='unchanged'
    cli('rollback', tx, '--json')
    assert available.read_bytes()==baseline and request(name,'/edited')!=(200,b'edited')

    script('raise SystemExit(4)')
    cli(*edit, ok=False)
    assert available.read_bytes()==baseline
    script('path.write_text(path.read_text().replace("server {","server { unknown_option yes;"))')
    cli(*edit, '--dry-run', ok=False)
    cli('site','disable',name,'--json')
    cli(*edit, ok=False)
    assert available.read_bytes()==baseline
    cli('site','enable',name,'--json')
    script('path.write_text(path.read_text().replace("php.sock", "missing-fpm.sock"))')
    cli(*edit, ok=False)
    assert available.read_bytes()==baseline and request(name, '/')==(200,b'||')
    script('path.write_text(path.read_text()+"# editor change\\n")\n'
           f'with Path({str(available)!r}).open("ab") as f: f.write(b"# concurrent change\\n")')
    cli(*edit, ok=False)
    assert available.read_bytes()==baseline+b'# concurrent change\n'
    available.write_bytes(original)

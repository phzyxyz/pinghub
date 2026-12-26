"""Offline positive and negative cases. No provider or external processes from packages."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

tool = Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory() as tmp:
    work = Path(tmp)
    def run(*args, ok=True):
        p = subprocess.run([tool,*args],cwd=work,capture_output=True,text=True)
        if (p.returncode == 0) != ok:
            raise RuntimeError(str(args)+p.stderr)
        return p.stdout
    for folder in ['hostinger','system','backup','queue',*json.loads(Path('plugins/operations/catalog.json').read_text())]:
        path = Path('plugins',folder).resolve()
        v=json.loads(run('test', path, '--json'))
        print(folder,len(v['cases']),'fixtures')
    run('new','queue','--source','feed')
    run('preview','queue')
    assert 'PH_FIXTURES' not in (work/'queue/preview.html').read_text()
    preview = work/'queue/preview.html'
    preview.unlink()
    target = work/'keep'
    target.write_text('untouched')
    preview.hardlink_to(target)
    run('preview','queue')
    assert target.read_text() == 'untouched'
    if sys.platform != 'win32':
        preview.unlink()
        preview.symlink_to(target)
        run('preview','queue',ok=False)
        assert target.read_text() == 'untouched'
    run('keygen','dev.phkey')
    run('pack','queue','dev.phkey','one.phplug')
    run('pack','queue','dev.phkey','two.phplug')
    assert (work/'one.phplug').read_bytes()==(work/'two.phplug').read_bytes()
    assert json.loads(run('diff','one.phplug','two.phplug'))=={}
    info = json.loads(run('compare','queue','one.phplug'))
    # Private submissions must not grant themselves a reviewed badge.
    import runpy
    directory = Path(__file__).with_name("monitor-directory.py").resolve()
    fields = runpy.run_path(str(directory))["identity"](info, (work/'one.phplug').stat().st_size)
    template = json.loads(Path('plugins/directory/org.pinghub.system@0.1.0.json').read_text())
    record = {**template, **fields, "artifact":"https://example.test/queue.phplug"}
    def submit(change, expected):
        (work/"record.json").write_text(json.dumps({**record, **change}))
        result = subprocess.run([sys.executable,directory,tool,'--submission','record.json','one.phplug'],
                                cwd=work, capture_output=True)
        assert (result.returncode == 0) == expected, change
    submit({}, True)
    for change in [{"apiVersion":True}, {"sourceURL":"https://"+record["commit"]+".example.test/main"},
                   {"sourceURL":record["sourceURL"]+"/../%2e%2e/main"},
                   {"issues":"https://user@example.test/issues"},
                   {"status":"reviewed","testedHosts":["unverified"]}]:
        submit(change, False)
    for file,key,bad in [('manifest','apiVersion',2),('manifest','id','con.bad'),('manifest','permissions',['feed.read']),
                         ('manifest','minimumIntervalSeconds',29),('config.schema','intervalSeconds',10),
                         ('config.schema','retentionDays',8),('fixture','expected',[0])]:
        path=work/'queue'/(file+'.json')
        original=path.read_text()
        path.write_text(json.dumps({**json.loads(original),key:bad}))
        assert 'error' in json.loads(run('lint','queue',ok=False))
        path.write_text(original)
    tampered=bytearray((work/'one.phplug').read_bytes())
    tampered[len(tampered)//2]^=1
    (work/'tampered.phplug').write_bytes(tampered)
    run('inspect','tampered.phplug',ok=False)
    print('Deterministic package, source, offline preview and rejection checks passed')

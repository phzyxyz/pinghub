"""Validate offline records with a local verifier. Never resolve a submitted URL."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
from urllib.parse import urlsplit
from datetime import date, datetime, timezone

ROOT = Path(__file__).resolve().parents[1]
RECORDS = ROOT/'plugins/directory'
BUNDLE = ROOT/'crates/pinghub-admin/src/plugins/bundled.json'
SOURCES = {
    'org.pinghub.hostinger-vps': ('hostinger', 'Compare VM CPU limits and throttling with local load.', 'Hostinger token file'),
    'org.pinghub.backup-status': ('backup', 'Check the last backup outcome, duration, bytes and age.', 'External backup writer'),
    'org.pinghub.system': ('system', 'See a first reading without connecting an external account.', 'None')
}
for slug, (_, description, _) in json.loads((ROOT/'plugins/operations/catalog.json').read_text()).items():
    SOURCES['org.pinghub.'+slug] = (slug, description, 'External operations feed')

def require(ok, why):
    if not ok:
        raise ValueError(why)

def identity(info, size):
    m = info['manifest']
    return {**{k:m[k] for k in ['id','version','name','source','permissions','apiVersion']},
            'publisher':info['publisher'],'digest':info['digest'],'bytes':size,
            'fingerprint':hashlib.sha256(base64.b64decode(info['publisher'],validate=True)).hexdigest()}

def initial(record, commit):
    name, purpose, requires = SOURCES[record['id']]
    repo='https://github.com/phzyxyz/pinghub'
    record.update(purpose=purpose,maintainer='Phzyx',issues=repo+'/issues',security=repo+'/security/policy',
                  license='Apache-2.0',sourceURL=repo+'/tree/'+commit+'/plugins/'+name,commit=commit,
                  artifact='builtin:'+record['digest'],testedHosts=[],platforms=['Linux','macOS','Windows'],
                  requires=requires,reviewDate=datetime.now(timezone.utc).date().isoformat(),changes='Initial offline pilot',status='experimental')
    path=RECORDS/(record['id']+'@'+record['version']+'.json')
    with path.open('x') as f:
        json.dump(record,f,indent=2)
        f.write('\n')

def validate(record, info, size):
    for key,val in identity(info,size).items():
        require(record.get(key)==val, 'Signed field differs: '+key)
    schema=json.loads((ROOT/'plugins/schemas/record.json').read_text())
    require(set(record)==set(schema['required']), 'Missing or extra directory fields')
    for k,v in record.items():
        require(type(v) is {'integer':int,'string':str,'array':list}[schema['properties'][k]['type']], 'Invalid field '+k)
        if isinstance(v,list):
            require(len(v)<=32 and (v or k=='testedHosts') and all(isinstance(x,str) for x in v), k)
        for x in (v if isinstance(v,list) else [v]):
            if isinstance(x,str):
                require(0<len(x)<=512 and x.isprintable() and x.strip()==x,'Invalid text '+k)
    require(record['status'] in schema['properties']['status']['enum'], 'Invalid review state')
    require(date.fromisoformat(record['reviewDate'])<=datetime.now(timezone.utc).date(),'Future review date')
    require(re.fullmatch('[0-9a-f]{40}',record['commit']), 'Expected a full source commit')
    for k in ('sourceURL','issues','security','artifact'):
        if k=='artifact' and record[k]=='builtin:'+record['digest'] and record['id'] in SOURCES:
            continue
        url = record[k]
        u = urlsplit(url)
        require(u.scheme == 'https' and u.hostname and u.username is None and u.port != 0
                and not any(c.isspace() or c in '\\?#' for c in url), 'Invalid URL '+k)
        if k == 'sourceURL':
            parts = u.path.split('/')
            require(record['commit'] in parts and not any(
                part.lower().replace('%2e', '.') in ('.', '..') for part in parts
            ), 'Pin source commit in the source path')
    if record['status']=='reviewed':
        require(record['testedHosts'],'Review requires compatibility evidence')

def main():
    p=argparse.ArgumentParser()
    p.add_argument('tool',type=Path)
    p.add_argument('--initialize')
    p.add_argument('--snapshot',type=Path)
    p.add_argument('--submission',nargs=2,type=Path,metavar=('RECORD','ARTIFACT'))
    a=p.parse_args()
    def read(*args):
        return json.loads(subprocess.check_output([a.tool,*args]))
    if a.submission:
        path,asset=a.submission
        require(all(p.is_file() and not p.is_symlink() for p in (path,asset)), 'Expected regular submission files')
        require(path.stat().st_size<=16384 and asset.stat().st_size<=524288,'Input too large')
        record=json.loads(path.read_text())
        validate(record,read('inspect',asset),asset.stat().st_size)
        require(record['id'] != 'org.pinghub' and not record['id'].startswith('org.pinghub.'),'Reserved namespace')
        require(record['status'] == 'experimental', 'Only maintainers assign a review status')
        for existing in RECORDS.glob('*.json'):
            old=json.loads(existing.read_text())
            if old['id']==record['id']:
                require(old['publisher']==record['publisher'] and old['version']!=record['version'],'Ownership conflict or duplicate release')
        print('Signature and metadata match. Source, license and identity require human review.')
        return
    records=[]
    for item in json.loads(BUNDLE.read_text()):
        raw=base64.b64decode(item.pop('package'),validate=True)
        name=SOURCES[item['manifest']['id']][0]
        with tempfile.TemporaryDirectory() as tmp:
            asset=Path(tmp)/'monitor.phplug'
            asset.write_bytes(raw)
            info=read('compare',ROOT/'plugins'/name,asset)
        require(all(info[k]==v for k,v in item.items()),'Bundle differs from signed metadata')
        i=identity(info,len(raw))
        if a.initialize and not (RECORDS/(i['id']+'@'+i['version']+'.json')).exists():
            initial(i,a.initialize)
        record=json.loads((RECORDS/(i['id']+'@'+i['version']+'.json')).read_text())
        validate(record,info,len(raw))
        records.append(record)
        print(i['id'],i['digest'],len(raw),'bytes',record['status'])
    require({r['id'] for r in records}==set(SOURCES) and len(records)==len(SOURCES),'Missing or duplicate monitor')
    require(len({r['publisher'] for r in records})==1,'Unexpected built-in signer')
    if a.snapshot:
        a.snapshot.write_text(json.dumps(records,indent=2)+'\n')
if __name__=='__main__':
    main()

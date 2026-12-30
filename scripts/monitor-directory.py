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

BUILTIN_FINGERPRINT = '6ebb36edad1dcb3f4a20f03d4f2e99c7aa3b3848e36c64b7f83a86ae1f99aecc'
HOST_VERSION = r'(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}'


def unique_object(pairs):
    obj = dict(pairs)
    require(len(pairs) == len(obj), 'Duplicate JSON field')
    return obj


def load_record(path):
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= 16384,
            'Expected a regular record of at most 16 KiB')
    record = json.loads(path.read_text(encoding='utf-8'), object_pairs_hook=unique_object)
    require(isinstance(record, dict), 'Expected a record object')
    return record


def field(key, value, schema):
    kind = schema['type']
    require(type(value) is {'integer': int, 'string': str, 'array': list}[kind], 'Invalid field '+key)
    if 'const' in schema:
        require(value == schema['const'], 'Invalid constant '+key)
    if 'enum' in schema:
        require(value in schema['enum'], 'Invalid choice '+key)
    if kind == 'integer':
        require(schema.get('minimum', value) <= value <= schema.get('maximum', value), 'Out of range '+key)
    elif kind == 'array':
        require(schema.get('minItems', 0) <= len(value) <= schema['maxItems'], 'Invalid count '+key)
        for item in value:
            field(key, item, schema['items'])
        if schema.get('uniqueItems'):
            require(len(value) == len(set(value)), 'Duplicate '+key)
    else:
        require(schema.get('minLength', 1) <= len(value) <= schema.get('maxLength', 512)
                and value.isprintable() and value.strip() == value, 'Invalid text '+key)
        if 'pattern' in schema:
            require(re.fullmatch(schema['pattern'], value), 'Invalid format '+key)


def compatibility(record, releases):
    last = next((v for v in releases if v in record['testedHosts']), None)
    return dict(id=record['id'], digest=record['digest'], status=record['status'],
                lastTested=last, needsRetest=not set(releases[:2]).intersection(record['testedHosts']))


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
    for key, value in record.items():
        field(key, value, schema['properties'][key])
    require(re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}',record['reviewDate']), 'Expected YYYY-MM-DD')
    require(date.fromisoformat(record['reviewDate'])<=datetime.now(timezone.utc).date(),'Future review date')
    require(re.fullmatch('[0-9a-f]{40}',record['commit']), 'Expected a full source commit')
    for k in ('sourceURL','issues','security','artifact'):
        if k=='artifact' and record[k]=='builtin:'+record['digest'] and record['id'] in SOURCES:
            continue
        url = record[k]
        u = urlsplit(url)
        require(u.scheme == 'https' and u.hostname and u.username is None and u.port != 0
                and '%' not in u.netloc and not u.netloc.endswith(':')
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
    p.add_argument('--compatibility', type=Path, help='Report stale host evidence without changing trust')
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
        record=load_record(path)
        validate(record,read('inspect',asset),asset.stat().st_size)
        require(record['id'] != 'org.pinghub' and not record['id'].startswith('org.pinghub.'),'Reserved namespace')
        require(record['status'] == 'experimental', 'Only maintainers assign a review status')
        for existing in RECORDS.glob('*.json'):
            old=load_record(existing)
            if old['id']==record['id']:
                require(old['publisher']==record['publisher'] and old['version']!=record['version'],'Ownership conflict or duplicate release')
        print('Signature and metadata match. Source, license and identity require human review.')
        return
    records=[]
    paths=set()
    for item in json.loads(BUNDLE.read_text()):
        raw=base64.b64decode(item.pop('package'),validate=True)
        name=SOURCES[item['manifest']['id']][0]
        with tempfile.TemporaryDirectory() as tmp:
            asset=Path(tmp)/'monitor.phplug'
            asset.write_bytes(raw)
            info=read('compare',ROOT/'plugins'/name,asset)
        require(all(info[k]==v for k,v in item.items()),'Bundle differs from signed metadata')
        i=identity(info,len(raw))
        require(i['fingerprint']==BUILTIN_FINGERPRINT, 'Unexpected signer')
        if a.initialize and not (RECORDS/(i['id']+'@'+i['version']+'.json')).exists():
            initial(i,a.initialize)
        path=RECORDS/(i['id']+'@'+i['version']+'.json')
        paths.add(path)
        record=load_record(path)
        validate(record,info,len(raw))
        records.append(record)
        print(i['id'],i['digest'],len(raw),'bytes',record['status'])
    require({r['id'] for r in records}==set(SOURCES) and len(records)==len(SOURCES),'Missing or duplicate monitor')
    require(len({r['publisher'] for r in records})==1,'Unexpected built-in signer')
    require(set(RECORDS.glob('*.json')) == paths, 'Unverified entry in the built-in directory')
    if a.compatibility:
        releases = re.findall(r'^## \[('+HOST_VERSION+r')\]', (ROOT/'CHANGELOG.md').read_text(encoding='utf-8'), re.M)
        require(len(releases) >= 2, 'Missing host release history')
        report = dict(hosts=releases[:2], monitors=[compatibility(r,releases) for r in records])
        a.compatibility.write_text(json.dumps(report, indent=2)+'\n', encoding='utf-8')
    if a.snapshot:
        a.snapshot.write_text(json.dumps(records,indent=2)+'\n')
if __name__=='__main__':
    main()

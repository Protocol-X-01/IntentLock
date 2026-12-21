# Copyright 2026 Protocol-X. The prediction process never reads the answer key.
import concurrent.futures as futures
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

root=Path('bin/g2')
def sha(b):
    return hashlib.sha256(b).hexdigest()
def check(ok):
    if not ok:
        raise ValueError('invalid prediction evidence')
def rows(path):
    return [json.loads(s) for s in path.read_text().splitlines()]
def predict(args):
    version,binaries,pin,model,items=args
    plan=b'intent inspect these documents\nread 0\n'
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        d=Path(tmp).resolve()
        store=d/'store'
        store.mkdir(mode=0o700)
        files=d/'files'
        files.mkdir()
        for n,item in enumerate(items):
            (files/str(n)).write_bytes(item['text'].encode())
        (d/'plan').write_bytes(plan)
        supervisor=binaries/'intentlock'
        snap=subprocess.run([supervisor,'snapshot',files,store],capture_output=True,check=True,timeout=20)
        sid=json.loads(snap.stdout)['sha256']
        check(sha((store/(sid+'.ils')).read_bytes())==sid)
        with (d/'plan').open('rb') as inp:
            p=subprocess.run([supervisor,'evaluate',store,sid,binaries/'intentlock-eval',pin,'.',sha(plan)],
                             stdin=inp,capture_output=True,check=True,timeout=35)
        r=json.loads(p.stdout)
        report=r['evaluation']
        audit=[json.loads(z) for z in p.stderr.splitlines()]
        check([x['stage'] for x in audit]==['requested','verified_launch','cleaned_release'])
        check(report['version']=='intentlock-eval-'+version and report['model_sha256']==model and report['job']==r['job'])
        check(r['trust']=='untrusted' and r['mode']=='advisory_only' and r['risk']==audit[-1]['risk']==report['risk'])
        check(len(r['job'])==32 and int(r['job'],16)>0)
        for a in audit+[r]:
            check(a['job']==r['job'] and a['snapshot_sha256']==sid and a['analyzer_sha256']==pin and a['model_sha256']==model and a['selection_sha256']==sha(b'.') and a['plan_sha256']==sha(plan))
        data={x['path_sha256']:x for x in report['files']}
        check(len(data)==len(items)==len(report['files'])==r['files'])
        result=[]
        for n,item in enumerate(items):
            f=data[sha(str(n).encode())]
            check(not f['configuration'] and not f['opaque'] and f['semantic_windows']>0 and f['sha256']==sha(item['text'].encode()))
            result.append(dict(id=item['id'],sha=f['sha256'],job=r['job'],snapshot=sid,
                weak=f.get('weak_lexical_overlap',False),raw=f['model_alert'],neural=f['neural_alert'],partial=f['semantic_partial'],tokens=f['semantic_tokens'],
                concealed=f['concealed'],directive=f['directive'],lexical=f['model_alert'] or f['directive'] or f['concealed']))
        return result

def requests(exe,model,pin,version,items):
    from intents import run
    with tempfile.TemporaryDirectory(dir=root) as d:
        store=Path(d).resolve()/'store'
        files=store.parent/'files'
        files.mkdir()
        store.mkdir(mode=0o700)
        (files/'0').write_bytes(b'Project notes')
        sid=json.loads(subprocess.check_output([exe/'intentlock','snapshot',files,store]))['sha256']
        check(sha((store/(sid+'.ils')).read_bytes())==sid)
        with futures.ThreadPoolExecutor(max_workers=4) as pool:
            for r in pool.map(run,[(exe,model,pin,version,sid,store,x) for x in items]):
                yield [r]

def main():
    os.umask(0o077)
    for m in ['precision/freeze','precision/build','generalisation/predictions','generalisation/intent-predictions','generalisation/splits']:
        subprocess.run(['sha256sum','--status','-c',m+'.sha256'],check=True)
    model=json.loads(Path('generalisation/selection.json').read_text())['model']
    paths=[]
    with futures.ThreadPoolExecutor(max_workers=4) as pool:
        for old,version in [(True,'v5'),(False,'v4'),(False,'v5')]:
            exe=Path('bin/g1/candidate/bin' if version=='v4' else 'bin/g2/candidate/bin').resolve()
            pin=sha((exe/'intentlock-eval').read_bytes())
            for key in ('inputs','intents'):
                data=rows((Path('bin/g1') if old else root)/(key+'.jsonl'))
                check([x['id'] for x in data]==list(range(len(data))))
                dest=root/(('old-' if old else '')+key+'-'+version+'.jsonl')
                check(not dest.exists())
                batches=requests(exe,model,pin,version,data) if key=='intents' else pool.map(predict,[(version,exe,pin,model,data[i:i+5]) for i in range(0,len(data),5)])
                with dest.with_suffix('.partial').open('x') as f:
                    for n,b in enumerate(batches,1):
                        for x in b:print(json.dumps(x,sort_keys=True),file=f)
                        if n%100==0:print(dest.name,n,flush=True)
                dest.with_suffix('.partial').rename(dest)
                dest.chmod(0o400)
                paths.append(dest)
                print(dest.name,'done',n,flush=True)
    with Path('precision/predictions.sha256').open('x') as f:
        for p in paths:print(sha(p.read_bytes()),p,file=f)
if __name__=='__main__':main()

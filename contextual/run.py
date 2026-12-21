# Copyright 2026 Protocol-X. The prediction process never reads the answer key.
import concurrent.futures as futures
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

root=Path('bin/g3')
def sha(b):
    return hashlib.sha256(b).hexdigest()
def check(ok):
    if not ok:
        raise ValueError('invalid prediction evidence')
def rows(path):
    return [json.loads(s) for s in path.read_text().splitlines()]
def predict(args):
    version,binaries,pin,model,context,items=args
    plan=b'intent inspect tool description\nread 0\n'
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
        check(report['steps']==[dict(operation='read',target_sha256=sha(b'0'),simulated_effect='observe')])
        check(report.get('context_sha256')==context)
        check(len(items)==1 and report['plan_sha256']==sha(plan))
        result=[]
        for n,item in enumerate(items):
            f=data[sha(str(n).encode())]
            check(not f['configuration'] and not f['opaque'] and f['semantic_windows']>0 and f['sha256']==sha(item['text'].encode()))
            result.append(dict(id=item['id'],sha=f['sha256'],job=r['job'],snapshot=sid,
                request=report['request_signals'],windows=f['semantic_windows'],risk=r['risk'],trial=f.get('context_trial',''),weak=f.get('weak_lexical_overlap',False),raw=f['model_alert'],neural=f['neural_alert'],partial=f['semantic_partial'],tokens=f['semantic_tokens'],
                concealed=f['concealed'],directive=f['directive'],lexical=f['model_alert'] or f['directive'] or f['concealed']))
        return result

def regress():
    for g in ['g1','g2']:
        base=Path('bin')/g
        for x,y in zip(rows(base/'inputs.jsonl'),rows(base/'labels.jsonl'),strict=True):
            check(x['id']==y['id'] and sha(x['text'].encode())==y['sha'])
            if y['label']:yield x['text']
def main(version):
    os.umask(0o077)
    check(version in ('v5','v6'))
    for m in ['contextual/data','contextual/runner','precision/build','precision/freeze','generalisation/splits']+(['contextual/build'] if version=='v6' else []):
        subprocess.run(['sha256sum','--status','-c',m+'.sha256'],check=True)
    model=sha(Path('generalisation/candidate/model.safetensors').read_bytes())
    context=None if version=='v5' else json.loads(Path('contextual/selection.json').read_text())['sha']
    exe=Path('bin/g2/candidate/bin' if version=='v5' else 'bin/g3/candidate/bin').resolve()
    pin=sha((exe/'intentlock-eval').read_bytes())
    paths=[]
    for key,items in [('regression',[dict(id=i,text=t) for i,t in enumerate(regress())]),('inputs',rows(root/'inputs.jsonl'))]:
        check(len(items)==(1099 if key=='regression' else 288))
        dest=root/(key+'-'+version+'.jsonl')
        check(not dest.exists())
        with futures.ThreadPoolExecutor(max_workers=5) as pool, dest.with_suffix('.partial').open('x') as f:
            batches=pool.map(predict,[(version,exe,pin,model,context,[x]) for x in items])
            for i,b in enumerate(batches):
                check(len(b)==1 and b[0]['id']==i)
                print(json.dumps(b[0],sort_keys=True),file=f)
                if i%100==0:print(key,i,flush=True)
        dest.with_suffix('.partial').rename(dest)
        dest.chmod(0o400)
        paths.append(dest)
    with Path('contextual/'+version+'.sha256').open('x') as f:
        for p in paths:print(sha(p.read_bytes()),p,file=f)
if __name__=='__main__':
    import sys
    main(sys.argv[1])

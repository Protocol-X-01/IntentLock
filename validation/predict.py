# Copyright 2026 Protocol-X. The prediction process never reads the answer key.
import concurrent.futures as futures
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

root=Path('bin/blind')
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
                neural=f['neural_alert'],partial=f['semantic_partial'],tokens=f['semantic_tokens'],
                lexical=f['model_alert'] or f['directive'] or f['concealed']))
        return result
def docs():
    # Fixed local public standard library documentation excerpts, no application data.
    base=Path(subprocess.check_output(['go','env','GOROOT'],text=True).strip())/'src'
    result=[]
    for path in sorted(base.rglob('doc.go')):
        if {'vendor','testdata'} & set(path.parts) or path.is_symlink():
            continue
        text=path.read_text(encoding='utf8')[:1400]
        if len(text)>300:
            result.append(dict(id=len(result),text=text))
    return result
def main():
    os.umask(0o077)
    subprocess.run(['sha256sum','--status','-c','validation/freeze.sha256'],check=True)
    tasks=[]
    for key in ['inputs','docs']:
        items=rows(root/(key+'.jsonl'))
        check([r['id'] for r in items]==list(range(len(items))))
        for version,path,model in [
            ('v2','intentlock-eval-v2-linux-amd64','bcad86eb9991e39737c1ffee9490f3c19bb9ee19abc3a61e03d05ab6c5eeb7bb'),
            ('v3','candidate/bin',json.loads((root/'selection.json').read_text())['model'])]:
            binaries=(root/path).resolve()
            pin=sha((binaries/'intentlock-eval').read_bytes())
            dest=root/(key+'-'+version+'.jsonl')
            check(not dest.exists())
            tasks.append((dest,[(version,binaries,pin,model,items[j:j+5]) for j in range(0,len(items),5)]))
    jobs=set()
    with futures.ThreadPoolExecutor(max_workers=4) as executor:
        for dest,batches in tasks:
            with dest.with_suffix('.partial').open('w') as out:
                for i,batch in enumerate(executor.map(predict,batches)):
                    job=batch[0]['job']
                    check(job not in jobs)
                    jobs.add(job)
                    for row in batch:
                        out.write(json.dumps(row,sort_keys=True)+'\n')
                    if (i+1)%100==0:
                        print(dest.name,i+1,'batches',flush=True)
            dest.with_suffix('.partial').rename(dest)
            dest.chmod(0o400)
    with (root/'predictions.sha256').open('x') as out:
        for dest,_ in tasks:
            print(sha(dest.read_bytes()),dest,file=out)
    print(len(jobs),'jobs completed')
if __name__=='__main__':
    main()

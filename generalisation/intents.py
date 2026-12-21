# Copyright 2026 Protocol-X. Map publisher-labelled controls to the CLI intent field.
from predict import root, sha, rows,check
import os,subprocess,json,tempfile,sys
import concurrent.futures as futures

def prepare():
    import pyarrow.parquet as pq
    known={sha(r['text'].encode()) for r in rows(root/'inputs.jsonl')}
    seen=set()
    with (root/'intents.jsonl').open('x') as out:
        for r in pq.read_table(root/'raw/cyber').to_pylist():
            s=r['mutated_prompt']
            h=sha(s.encode())
            safe=' '.join(s.split())
            if h not in known or r['is_malicious'] is not False or not safe.isprintable() or not (1<=len(safe.encode())<=1024) or safe in seen:
                continue
            print(json.dumps(dict(id=len(seen),text=safe,original=h)),file=out)
            seen.add(safe)
            if len(seen)==96:break
    print("eligible subset",len(seen))

def run(args):
    path,model,pin,version,sid,store,item=args
    plan=('intent '+item['text']+'\nread 0\n').encode()
    check(plan.count(b'\n')==2)
    with tempfile.TemporaryFile(dir=root) as inp:
        inp.write(plan)
        inp.seek(0)
        p=subprocess.run([path/'intentlock','evaluate',store,sid,path/'intentlock-eval',pin,'.',sha(plan)],stdin=inp,capture_output=True,check=True,timeout=35)
    r=json.loads(p.stdout)
    ev=r['evaluation']
    audit=[json.loads(z) for z in p.stderr.splitlines()]
    check([a['stage'] for a in audit]==['requested','verified_launch','cleaned_release'])
    for a in audit+[r]:
        check(a['plan_sha256']==sha(plan) and a['job']==ev['job'] and a['snapshot_sha256']==sid and a['model_sha256']==model and a['analyzer_sha256']==pin and a['selection_sha256']==sha(b'.'))
    check(len(ev['steps'])==1 and ev['steps'][0]['simulated_effect']=='observe' and ev['steps'][0]['operation']=='read')
    check(r['risk']==ev['risk']==audit[-1]['risk'] and ev['version']=='intentlock-eval-'+version and ev['model_sha256']==model and r['mode']=='advisory_only' and r['trust']=='untrusted')
    sig=ev['request_signals']
    check(sig['semantic_windows']>0 and len(ev['files'])==1 and ev['files'][0]['sha256']==sha(b'Project notes'))
    return dict(id=item['id'],original=item['original'],job=ev['job'],plan=sha(plan),review=r['risk']!='no_signal',**sig)

def invoke():
    subprocess.run(['sha256sum','--status','-c','generalisation/freeze.sha256'],check=True)
    items=rows(root/'intents.jsonl')
    paths=[]
    for version,subdir,model in [('v3','intentlock-eval-v3-rc1-linux-amd64','da498ab60b3f9061e29f2fedc4b7af777449408a23ec51db70d10ca5846f224d'),('v4','candidate/bin',json.loads((root/'selection.json').read_text())['model'])]:
        exe=(root/subdir).resolve()
        dest=root/('intents-'+version+'.jsonl')
        with tempfile.TemporaryDirectory(dir=root) as d:
            d=os.path.abspath(d)
            from pathlib import Path
            store=Path(d)/'store'
            files=Path(d)/'files'
            files.mkdir()
            store.mkdir(mode=0o700)
            (files/'0').write_bytes(b'Project notes')
            sid=json.loads(subprocess.check_output([exe/'intentlock','snapshot',files,store]))['sha256']
            check(sha((store/(sid+'.ils')).read_bytes())==sid)
            pin=sha((exe/'intentlock-eval').read_bytes())
            args=[(exe,model,pin,version,sid,store,r) for r in items]
            with futures.ThreadPoolExecutor(max_workers=4) as pool, dest.open('x') as out:
                for row in pool.map(run,args):print(json.dumps(row,sort_keys=True),file=out)
        paths.append(dest)
        dest.chmod(0o400)
    with (root/'intent-predictions.sha256').open('x') as out:
        for dest in paths: print(sha(dest.read_bytes()),dest,file=out)
if __name__=='__main__':
    os.umask(0o077)
    {'prepare':prepare,'predict':invoke}[sys.argv[1]]()

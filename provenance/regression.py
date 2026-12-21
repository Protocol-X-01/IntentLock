# Copyright 2026 Protocol-X. Replay locked single-file studies, no tuning.
import sys,os,json,subprocess
from pathlib import Path
sys.path.insert(0,'contextual')
from run import check,rows,predict,regress,sha,futures,root
os.umask(0o077)
for m in ['provenance/worker','contextual/replay','contextual/runner','contextual/data','generalisation/splits','precision/freeze']:
    subprocess.run(['sha256sum','--status','-c',m+'.sha256'],check=True)
exe=Path('bin/g4/candidate/bin').resolve()
model=sha(Path('generalisation/candidate/model.safetensors').read_bytes())
context=json.loads(Path('contextual/selection.json').read_text())['sha']
pin=sha((exe/'intentlock-eval').read_bytes())
ids=set()
for key,items in [('regression',[dict(id=i,text=t) for i,t in enumerate(regress())]),('inputs',rows(root/'inputs.jsonl'))]:
    old=rows(root/(key+'-advisory.jsonl'))
    dest=Path('bin/g4')/(key+'-v7.jsonl')
    with futures.ThreadPoolExecutor(max_workers=4) as pool,dest.open('x') as out:
        batches=pool.map(predict,[('v7',exe,pin,model,context,[x]) for x in items])
        for i,(prior,b) in enumerate(zip(old,batches,strict=True)):
            check(len(b)==1 and i==b[0]['id'])
            r=b[0]
            check(dict(prior,job=r['job'])==r and r['job'] not in ids)
            ids.add(r['job'])
            print(json.dumps(r),file=out)
            if i%200==0:print(key,i,flush=True)
    print(key,len(old),'identical decisions and signals',flush=True)
check(len(ids)==1387)

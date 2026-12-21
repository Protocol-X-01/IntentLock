# Copyright 2026 Protocol-X. Post-study verification only.
from run import check,rows,root,sha,predict,regress,futures
from pathlib import Path
import os,subprocess,json,sys
def verify():
    jobs=set()
    for m in ['data','build','advisory','v5','v6','replay']:
        subprocess.run(['sha256sum','--status','-c','contextual/'+m+'.sha256'],check=True)
    for key in ['regression','inputs']:
        n=0
        for before,study,new in zip(*[rows(root/(key+'-'+name+'.jsonl')) for name in ('v5','v6','advisory')],strict=True):
            for j in [before,study,new]:
                check(j['job'] not in jobs)
                jobs.add(j['job'])
            check(new['trial']==study['trial'])
            check({k:v for k,v in new.items() if k not in ('job','trial')}=={k:v for k,v in before.items() if k not in ('job','trial')})
            if new['trial']:check(new['risk']=='review')
            n+=1
        print(key,n,'decisions unchanged')
    check(len(jobs)==4161)
    print('PASS 4161 unique jobs across three versions')
def invoke():
    os.umask(0o077)
    subprocess.run(['sha256sum','--status','-c','contextual/advisory.sha256'],check=True)
    exe=(root/'advisory/bin').resolve()
    model=sha(Path('generalisation/candidate/model.safetensors').read_bytes())
    context=json.loads(Path('contextual/selection.json').read_text())['sha']
    pin=sha((exe/'intentlock-eval').read_bytes())
    files=[]
    for key,items in [('regression',[dict(id=i,text=t) for i,t in enumerate(regress())]),('inputs',rows(root/'inputs.jsonl'))]:
        dest=root/(key+'-advisory.jsonl')
        with futures.ThreadPoolExecutor(max_workers=5) as pool,dest.open('x') as out:
            for i,b in enumerate(pool.map(predict,[('v6-advisory',exe,pin,model,context,[x]) for x in items])):
                check(len(b)==1 and b[0]['id']==i)
                print(json.dumps(b[0]),file=out)
                if i%100==0:print(key,i,flush=True)
        dest.chmod(0o400)
        files.append(dest)
    with Path('contextual/replay.sha256').open('x') as out:
        for p in files:print(sha(p.read_bytes()),p,file=out)
if __name__=='__main__':
    if sys.argv[1:]==['run']:invoke()
    verify()

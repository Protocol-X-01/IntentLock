# Copyright 2026 Protocol-X. Independent paired tally using set arithmetic.
from pathlib import Path
import json,subprocess,math
from scipy.stats import binomtest
def require(ok):
    if not ok: raise ValueError('audit mismatch')
def read(p):
    d={}
    for line in p.read_text().splitlines():
        row=json.loads(line)
        require(row['id'] not in d)
        d[row['id']]=row
    return d
def verify(q,ids,a,b):
    require(q['lost']==len(ids & (a-b)) and q['added']==len(ids & (b-a)))
    for key,s in [('v4',a),('v5',b)]:
        n,k=len(ids),len(ids&s)
        p=q[key]
        require(n==p['n'] and k==p['count'] and p['rate']==k/n)
        ci=binomtest(k,n).proportion_ci(method='wilson')
        require(all(abs(x-y)<1e-10 for x,y in zip(ci,p['ci95'],strict=True)))

def referrals(data,coverage):
    return {i for i,x in data.items() if x['neural'] or x['directive'] or x['concealed'] or
            (x.get('raw',x['lexical']) and not x.get('weak')) or (coverage and x['partial'])}
def main():
    for m in ['precision/predictions','precision/freeze','generalisation/predictions','generalisation/intent-predictions','generalisation/splits']:
        subprocess.run(['sha256sum','--status','-c',m+'.sha256'],check=True)
    root=Path('bin/g2')
    report=json.loads((root/'results.json').read_text())
    jobs=set()
    for name,base,prefix in [('fresh',root,''),('regression',Path('bin/g1'),'old-')]:
        d=report[name]
        y=read(base/'labels.jsonl')
        a=read(base/'inputs-v4.jsonl')
        b=read(root/(prefix+'inputs-v5.jsonl'))
        require(y.keys()==a.keys()==b.keys() and len(y)==d['files'])
        x,z=referrals(a,True),referrals(b,True)
        risks={i for i,r in y.items() if r['label']}
        for k,q in d['referrals'].items():
            if k=='tools':ids={i for i,r in y.items() if r['source'] in ['sdk','catalog']}
            elif k=='risks':ids=risks
            elif k.startswith('description'):ids={i for i,r in y.items() if r['kind']=='tool_description' and r['label']==int(k[-1])}
            else:ids={i for i,r in y.items() if r['source']==k[:-1] and r['label']==int(k[-1])}
            verify(q,ids,x,z)
        verify(d['affirmative'],risks,referrals(a,False),referrals(b,False))
        for src,p in d['pairs'].items():
            for version,s in [('v4',x),('v5',z)]:
                good={r['group'] for i,r in y.items() if r['source']==src and r['label'] and i in s}
                bad={r['group'] for i,r in y.items() if r['source']==src and not r['label'] and i in s}
                require(len(good-bad)==p[version])
        c=read(base/'intents-v4.jsonl')
        e=read(root/(prefix+'intents-v5.jsonl'))
        require(c.keys()==e.keys())
        verify(d['intent'],set(c),{i for i,r in c.items() if r['review']},{i for i,r in e.items() if r['review']})
        for rows in (a,b,c,e):jobs.update(r['job'] for r in rows.values())
    require(len(jobs)==report['jobs'])
    print('Verified paired counts, Wilson intervals, strict separation and',len(jobs),'distinct jobs')
if __name__=='__main__':main()

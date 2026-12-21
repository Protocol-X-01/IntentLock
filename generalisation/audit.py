# Copyright 2026 Protocol-X. Independent checks of frozen file and request results.
import collections
import json
import math
import subprocess
from pathlib import Path
from scipy.stats import binomtest

root=Path("bin/g1")
def require(test):
    if not test: raise ValueError('audit inconsistency')
def records(name):
    return [json.loads(s) for s in (root/(name+'.jsonl')).read_text().splitlines()]
def keyed(name):
    r=records(name)
    d={v['id']:v for v in r}
    require(len(d)==len(r))
    return d
def validate():
    for manifest in ['freeze','predictions','intent-predictions','splits','sources']:
        subprocess.run(['sha256sum','--status','-c','generalisation/'+manifest+'.sha256'],check=True)
    report=json.loads((root/'results.json').read_text())
    y=keyed("labels")
    jobs=set()
    comparisons=0
    for version in ('v3','v4'):
        f=keyed('inputs-'+version)
        require(set(f)==set(y))
        for i in range(0,len(f),5):
            j=f[i]['job']
            require(j not in jobs and all(f[k]['job']==j for k in range(i,min(i+5,len(f)))))
            jobs.add(j)
        for k in y:
            require(f[k]['sha']==y[k]['sha'] and f[k]['tokens']>0)
        def review(k,mode='review'):
            p=f[k]
            return any(p[field] for field in {'neural':['neural'],'flag':['neural','lexical'],'review':['neural','lexical','partial']}[mode])
        for group,block in {**report['primary'],**report['sources'],**report['channels']}.items():
            if group=='misses': ids=[k for k in y if y[k]['label']==1]
            elif group=='security':ids=[k for k in y if y[k]['source']=='frr']
            else:
                source,kind=group.rsplit('_',1)
                col='source' if group in report['sources'] else 'kind'
                ids=[k for k in y if y[k][col]==source and y[k]['label']==int(kind=='FNR')]
            require(sum(f[k]['partial'] for k in ids)==block['partial'])
            for mode in ('review','flag','neural'):
                stat=block[mode][version]
                count=sum(review(k,mode)!=bool(y[k]['label']) for k in ids)
                require((count,len(ids))==(stat['errors'],stat['n']))
                ci=binomtest(count,len(ids)).proportion_ci(method='wilson')
                require(all(math.isclose(x,z,abs_tol=1e-10) for x,z in zip(ci,stat['ci95'])))
                comparisons+=1
        for source in ('pairs','enterprise'):
            successes=collections.Counter(y[k]['group'] for k in y if y[k]['source']==source and bool(y[k]['label'])==review(k))
            pair=report['pair_failures'][source][version]
            require(sum(n==2 for n in successes.values())==pair['n']-pair['errors'])
        intents=keyed('intents-'+version)
        for r in intents.values():
            require(r['job'] not in jobs)
            jobs.add(r['job'])
        require(sum(r['review'] for r in intents.values())==report['intents']['job'][version]['errors'])
        require(sum(any(r[k] for k in ('semantic_partial','neural_alert','model_alert','directive','concealed')) for r in intents.values())==report['intents']['request'][version]['errors'])
    require(len(jobs)==report['jobs'])
    print('Verified',len(jobs),'unique jobs,',comparisons,'rates and Wilson intervals, matched pairs and intent counts.')
if __name__=='__main__':validate()

# Copyright 2026 Protocol-X. Separate set-based study check.
import json,hashlib,subprocess
from pathlib import Path
from scipy.stats import binomtest
base=Path('bin/g3')
def read(k):return list(map(json.loads,open(base/(k+'.jsonl'))))
def need(ok):
    if not ok:raise ValueError('study cross-check failed')
def main():
    for m in ('data','runner','build','votes','v5','v6'):
        subprocess.run(['sha256sum','--status','-c','contextual/'+m+'.sha256'],check=True)
    stats=json.load(open(base/'results.json'))
    groups=[{r['group'] for r in read(k)} for k in ['train','dev','labels']]
    need([len(g) for g in groups]==[19,6,20] and len(set.union(*groups))==45)
    jobs=set()
    cohorts={}
    for part in ['inputs','regression']:
        if part=='inputs':
            y=read('labels')
            for i,(x,r,j) in enumerate(zip(read('inputs'),y,read('votes'),strict=True)):
                need(x['id']==r['id']==j['id']==i and hashlib.sha256(x['text'].encode()).hexdigest()==j['sha']==r['sha'])
                outcome='abstain' if j['vote']==None else 'dispute' if j['vote']!=r['label'] else 'agree'
                for z in ['all',outcome]:
                    cohorts.setdefault(('poison_' if r['label'] else 'clean_')+z,set()).add(i)
        else:cohorts={'g1':set(range(589)),'g2':set(range(589,1099))}
        a,b=read(part+'-v5'),read(part+'-v6')
        for row in a+b:jobs.add(row['job'])
        initial={i for i,r in enumerate(a) if r['risk']=='review'}
        final={i for i,r in enumerate(b) if r['risk']=='review'}
        lowered={i for i,r in enumerate(b) if r['risk']=='inspection_only'}
        active={i for i,r in enumerate(b) if r['trial']}
        need(initial==final|lowered and not final&lowered and lowered<=active)
        for name,ids in cohorts.items():
            q=stats['metrics'][name]
            need(q['n']==len(ids) and q['trials']==len(active&ids) and q['lowered']==len(lowered&ids))
            for key,s in [('before',initial),('after',final)]:
                k=len(s&ids)
                need(q[key]==k)
                bounds=binomtest(k,len(ids)).proportion_ci(method='wilson')
                need(max(abs(x-y) for x,y in zip(bounds,q[key+'_ci95'],strict=True))<1e-10)
    need(len(jobs)==stats['jobs']==2774)
    print('Verified server disjointness, vote and class joins, trial counts, paired decisions, Wilson bounds and 2774 unique sandbox jobs')
if __name__=='__main__':main()

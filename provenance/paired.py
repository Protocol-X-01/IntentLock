# Copyright 2026 Protocol-X. Regression, not new labels. Simulated receipts.
from fixtures import fixture,check,sha,root,app
import json,os,sys,subprocess
from concurrent.futures import ThreadPoolExecutor
from collections import Counter
sys.path.insert(0,'contextual')
from run import rows,regress
from pathlib import Path
os.umask(0o077)
def run(arg):
    text,label,old,source=arg
    check(sha(text.encode())==old['sha'])
    with fixture({'0':text.encode()}) as f:
        a=f.review()
        check(a['queue']=='manual_review' and not a['publisher_verified'] and not a['reviewer_verified'])
        f.sign('publisher')
        b=f.review()
        check(b['publisher_verified'] and not b['reviewer_verified'] and b['queue']!='previously_reviewed')
        check(b['risk']==a['risk']==old['risk'] and a['trial']==b['trial']==old['trial'])
        check(a['evidence_sha256']==b['evidence_sha256'])
        for t in [a,b]:
            check(t['neural']==old['neural'] and t['directive']==old['directive'] and t['partial']==old['partial'] and t['concealed']==old['concealed'] and t['lexical']==old['raw'])
        vals=[a,b]
        if label==0 and b['trial']=='description_consistent':
            # Synthetic reviewer uses the prior external role as a proxy.
            f.sign('reviewer',b['evidence_sha256'])
            c=f.review()
            check(c['risk']==b['risk'] and c['neural'] and c['reviewer_verified'] and c['queue']=='manual_review' and c['prior_review'])
            vals.append(c)
        return dict(source=source,label=label,raw=b['risk'],trial=b['trial'],publisher=b['queue'],final=vals[-1]['queue'],jobs=[t['stages'][0]['job'] for t in vals])
def main():
    for key in ['provenance/worker','provenance/gateway','contextual/replay','contextual/data','precision/freeze','generalisation/splits']:
        subprocess.run(['sha256sum','--status','-c',key+'.sha256'],check=True)
    base=Path('bin/g3')
    tasks=[(x['text'],y['label'],o,'g3') for x,y,o in zip(rows(base/'inputs.jsonl'),rows(base/'labels.jsonl'),rows(base/'inputs-advisory.jsonl'),strict=True)]
    tasks.extend((text,1,o,'g1' if i<589 else 'g2') for i,(text,o) in enumerate(zip(regress(),rows(base/'regression-advisory.jsonl'),strict=True)))
    counts=Counter()
    jobs=set()
    with ThreadPoolExecutor(max_workers=5) as pool,(root/'pairs.jsonl').open('x') as out:
        for i,r in enumerate(pool.map(run,tasks)):
            for j in r['jobs']:
                check(j not in jobs)
                jobs.add(j)
            print(json.dumps(r),file=out)
            counts[r['source'],r['label'],r['raw'],r['final']]+=1
            if i%100==0:print(i+1,'cases',len(jobs),'sandbox jobs',flush=True)
    check(len(tasks)==1387)
    print('jobs',len(jobs))
    for k,v in sorted(counts.items()):print(*k,v)
if __name__=='__main__':main()

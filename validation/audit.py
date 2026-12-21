# Copyright 2026 Protocol-X. Independent calculation from sealed rows with SciPy.
import math,json,subprocess
from pathlib import Path
from scipy.stats import binomtest
root=Path("bin/blind")
def require(cond):
    if not cond: raise RuntimeError("independent check failed")
def keyed(name):
    items=[json.loads(line) for line in (root/(name+'.jsonl')).read_text().splitlines()]
    byid={x['id']:x for x in items}
    require(len(items)==len(byid))
    return byid
for manifest in ('freeze','predictions','splits'):
    subprocess.run(['sha256sum','--status','-c','validation/'+manifest+'.sha256'],check=True)
report=json.loads((root/'report.json').read_text())
tested=0
seen=set()
for key in ['docs','inputs']:
    labels=keyed('labels') if key=='inputs' else {i:dict(label=0,source='docs') for i in keyed('docs')}
    predictions=[keyed(key+'-'+v) for v in ['v2','v3']]
    for batch in predictions:
        require(batch.keys()==labels.keys())
        for i in range(0,len(labels),5):
            part=[batch[j] for j in range(i,min(i+5,len(labels)))]
            job=part[0]['job']
            require(job not in seen and all(p['job']==job for p in part))
            seen.add(job)
    for group,d in report.items():
        if group=='failed_gates' or (key=='docs')!=(group=='docs'):
            continue
        alias={'mosscap':'mtest','tensor-hijack':'hijack','tensor-extract':'extract','oasst':'otest'}
        include={i for i,r in labels.items() if group=='pooled' or alias.get(group,group)==r['source'] or (group=='deepset' and r['source'].startswith('deep'))}
        for name,values in d.items():
            y=int(name=='FNR')
            ids={i for i in include if labels[i]['label']==y}
            for mode,fields in [('neural',['neural']),('flag',['neural','lexical']),('review',['neural','lexical','partial'])]:
                errors=[]
                for tag,batch in zip(['v2','v3'],predictions):
                    err={i for i in ids if any(batch[i][field] for field in fields)!=y}
                    errors.append(err)
                    stat=values[mode][tag]
                    require(stat['n']==len(ids) and stat['errors']==len(err))
                    ci=binomtest(len(err),len(ids)).proportion_ci(method='wilson')
                    require(all(abs(x-z)<1e-10 for x,z in zip(ci,stat['ci95'])))
                good=len(errors[0]-errors[1])
                bad=len(errors[1]-errors[0])
                p=binomtest(good,good+bad).pvalue if good+bad else 1.
                require(math.isclose(p,values[mode]['paired_p'],rel_tol=1e-9))
                require((good,bad)==(values[mode]['corrected'],values[mode]['introduced']))
                tested+=1
print('Verified',tested,'paired comparisons, Wilson intervals, exact tests and',len(seen),'unique jobs')

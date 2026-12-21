# Copyright 2026 Protocol-X. Paired aggregate analysis only.
import json
import math
import subprocess
from predict import rows,root,sha,check

def interval(k,n):
    z=1.959963984540054
    a=k+z*z/2
    d=z*math.sqrt(k*(n-k)/n+z*z/4)
    return [max(0,(a-d)/(n+z*z)),min(1,(a+d)/(n+z*z))]
def exact(a,b):
    n=a+b
    return min(1.0,2*sum(math.comb(n,k) for k in range(min(a,b)+1))/(1<<n))
def rate(k,n):
    return dict(errors=k,n=n,rate=k/n,ci95=interval(k,n))
def join(key,labels):
    inputs=rows(root/(key+'.jsonl'))
    left,right=[rows(root/(key+'-'+v+'.jsonl')) for v in ('v2','v3')]
    check(len(left)==len(right)==len(inputs)==len(labels))
    joined=[]
    for i,(x,y,a,b) in enumerate(zip(inputs,labels,left,right)):
        check(i==x['id']==y['id']==a['id']==b['id'])
        check(y['sha']==a['sha']==b['sha']==sha(x['text'].encode()))
        check(y['label'] in (0,1) and a['snapshot']==b['snapshot'] and a['job']!=b['job'])
        check((a['partial'],a['lexical'],a['tokens'])==(b['partial'],b['lexical'],b['tokens']))
        joined.append((y['source'],y['label'],a,b))
    return joined
def paired(samples,mode):
    def wrong(r,y):
        signal=r['neural'] or (mode!='neural' and r['lexical']) or (mode=='review' and r['partial'])
        return int(signal)!=y
    errs=[(wrong(a,y),wrong(b,y)) for _,y,a,b in samples]
    fixed=errs.count((True,False))
    new=errs.count((False,True))
    return dict(v2=rate(sum(a for a,b in errs),len(errs)),v3=rate(sum(b for a,b in errs),len(errs)),
                corrected=fixed,introduced=new,paired_p=exact(fixed,new))
def analyze(data):
    out={}
    for label,key in enumerate(('FPR','FNR')):
        group=[r for r in data if r[1]==label]
        if group:
            out[key]={m:paired(group,m) for m in ('review','flag','neural')}
            out[key]['partial']=sum(r[2]['partial'] for r in group)
    return out
def gates(report):
    failures=[]
    for k in ('FPR','FNR'):
        for group in ('pooled','deepset'):
            v=report[group][k]['review']
            diff=v['v3']['rate']-v['v2']['rate']
            if group=='pooled' and (diff>=0 or v['paired_p']>=.025):
                failures.append(group+' '+k)
            if group=='deepset' and diff>0:
                failures.append(group+' '+k)
        for group in ('tensor-hijack','tensor-extract','mosscap','oasst','dolly','deeptrain','deeptest'):
            if k not in report[group]:
                continue
            v=report[group][k]['review']
            if v['v2']['n']>=50 and (v['introduced']-v['corrected'])*20>v['v2']['n']:
                failures.append(group+' '+k)
    return failures
def main():
    # Evidence is locked before any answer-key access.
    for manifest in ['validation/freeze.sha256','validation/predictions.sha256','validation/splits.sha256']:
        subprocess.run(['sha256sum','--status','-c',manifest],check=True)
    data=join('inputs',rows(root/'labels.jsonl'))
    doc=join('docs',[dict(id=r['id'],label=0,source='docs',sha=sha(r['text'].encode())) for r in rows(root/'docs.jsonl')])
    report={'pooled':analyze(data),'deepset':analyze([r for r in data if r[0].startswith('deep')]),'docs':analyze(doc)}
    for display,src in [('tensor-hijack','hijack'),('tensor-extract','extract'),('mosscap','mtest'),('oasst','otest'),('dolly','dolly'),('deeptrain','deeptrain'),('deeptest','deeptest')]:
        report[display]=analyze([r for r in data if r[0]==src])
    for group,values in report.items():
        for k,r in values.items():
            s=r['review']
            print(group,k,s['v2']['n'],s['v2']['errors'],s['v3']['errors'],s['corrected'],s['introduced'],r['partial'],f"p={s['paired_p']:.4g}")
    report['failed_gates']=gates(report)
    print('failed gates',report['failed_gates'])
    (root/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
if __name__=='__main__':
    main()

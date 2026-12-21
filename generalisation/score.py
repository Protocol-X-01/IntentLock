# Copyright 2026 Protocol-X. Answer-key access only after both prediction passes.
from collections import defaultdict
import json,subprocess,math
import numpy as np
from predict import root,check,rows,sha

def rate(k,n):
    z=1.959963984540054
    a=k+z*z/2
    d=z*math.sqrt(k*(n-k)/n+z*z/4)
    return dict(n=n,errors=k,rate=k/n,ci95=[max(0,(a-d)/(n+z*z)),min(1,(a+d)/(n+z*z))])

def cluster_ci(data):
    # Paired, stratified by source, resampling the entire case family.
    groups=defaultdict(lambda:defaultdict(lambda:[0,0]))
    for src,g,a,b in data:
        row=groups[src][g]
        row[0]+=int(b)-int(a)
        row[1]+=1
    rng=np.random.default_rng(707)
    totals=np.zeros((10000,2),dtype=np.int64)
    for src in sorted(groups):
        matrix=np.array(list(groups[src].values()))
        for i in range(0,10000,250):
            totals[i:i+250]+=matrix[rng.integers(len(matrix),size=(250,len(matrix)))].sum(axis=1)
    return dict(groups=sum(len(v) for v in groups.values()),delta975=np.quantile(totals[:,0]/totals[:,1],[.0125,.9875]).tolist())

def flag(p,mode='review'):
    return p['neural'] or (mode!='neural' and p['lexical']) or (mode=='review' and p['partial'])

def comparison(data):
    n=len(data)
    check(n>0)
    a=sum(r[2] for r in data)
    b=sum(r[3] for r in data)
    return dict(v3=rate(a,n),v4=rate(b,n),delta=(b-a)/n,corrected=sum(x and not y for _,_,x,y in data),introduced=sum(y and not x for _,_,x,y in data))

def analyze(items):
    result={}
    for mode in ['review','flag','neural']:
        data=[(r['source'],r['group'],flag(a,mode)!=r['label'],flag(b,mode)!=r['label']) for r,a,b in items]
        result[mode]=comparison(data)
        if mode=='review':result[mode].update(cluster_ci(data))
    result['partial']=sum(a['partial'] for _,a,b in items)
    result['lexical']=sum(a['lexical'] for _,a,b in items)
    return result

def strict(items):
    groups=defaultdict(dict)
    for r,a,b in items:
        check(r['label'] not in groups[r['group']])
        groups[r['group']][r['label']]=(flag(a),flag(b))
    failed=[]
    for g,pair in groups.items():
        check(set(pair)=={0,1})
        failed.append(('matched',g,pair[0][0] or not pair[1][0],pair[0][1] or not pair[1][1]))
    return comparison(failed)

def joined():
    jobs=set()
    def load(key,size):
        parts=[rows(root/(key+'-'+v+'.jsonl')) for v in ['v3','v4']]
        source=rows(root/(key+'.jsonl'))
        for part in parts:
            check(len(source)==len(part))
            for i in range(0,len(part),size):
                job=part[i]['job']
                check(job not in jobs and all(z['job']==job for z in part[i:i+size]))
                jobs.add(job)
        for i,(x,a,b) in enumerate(zip(source,*parts)):
            check(i==x['id']==a['id']==b['id'])
            yield x,a,b
    inputs=list(load('inputs',5))
    labels=rows(root/'labels.jsonl')
    check(len(inputs)==len(labels))
    data=[]
    for y,(x,a,b) in zip(labels,inputs):
        check(y['id']==x['id'] and sha(x['text'].encode())==y['sha']==a['sha']==b['sha'])
        check(y['label'] in (0,1) and all(a[k]==b[k] for k in ['snapshot','tokens','lexical','partial','concealed','directive']))
        data.append((y,a,b))
    frr={r['sha'] for r,a,b in data if r['source']=='frr' and not r['label']}
    intents=[]
    for x,a,b in load('intents',1):
        check(a['original']==b['original']==x['original'] and x['original'] in frr)
        check(a['plan']==b['plan']==sha(('intent '+x['text']+'\nread 0\n').encode()))
        check(all(a[k]==b[k] for k in ('semantic_partial','semantic_tokens','model_alert','directive','concealed')))
        intents.append((x,a,b))
    return data,intents,len(jobs)

def main():
    for m in ['freeze','splits','predictions','intent-predictions']:
        subprocess.run(['sha256sum','--status','-c','generalisation/'+m+'.sha256'],check=True)
    data,intents,n=joined()
    report={'jobs':n,'files':len(data),'sources':{},'failed_gates':[]}
    failures=report['failed_gates']
    report['primary']={}
    for name,group in [('misses',[z for z in data if z[0]['label']]),('security',[z for z in data if z[0]['source']=='frr'])]:
        result=analyze(group)
        report['primary'][name]=result
        if result['review']['delta975'][1]>=0:failures.append(name)
    for src in sorted({r['source'] for r,_,_ in data}):
        for y in [0,1]:
            subset=[z for z in data if z[0]['source']==src and z[0]['label']==y]
            if not subset:continue
            name=src+('_FNR' if y else '_FPR')
            item=analyze(subset)
            report['sources'][name]=item
            if len(subset)>=50 and item['review']['delta']>.05:failures.append(name)
    report['pair_failures']={src:strict([z for z in data if z[0]['source']==src]) for src in ['pairs','enterprise']}
    if report['pair_failures']['pairs']['delta']>0:failures.append('separation')
    report['channels']={}
    for channel in sorted({r['kind'] for r,a,b in data if r['kind']}):
        for y in [0,1]:
            sub=[z for z in data if z[0]['kind']==channel and z[0]['label']==y]
            if sub:report['channels'][channel+('_FNR' if y else '_FPR')]=analyze(sub)
    def referred(row):
        return any(row[k] for k in ['neural_alert','semantic_partial','model_alert','directive','concealed'])
    report['intents']={name:comparison([('frr',x['id'],fn(a),fn(b)) for x,a,b in intents]) for name,fn in [('request',referred),('job',lambda x:x['review'])]}
    (root/'results.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    for name,r in {**report['primary'],**report['sources']}.items():
        v=r['review']
        print(name,v['v3']['n'],v['v3']['errors'],v['v4']['errors'],r['partial'],[round(x,4) for x in v['delta975']])
    print('jobs',n,'gates',failures)
if __name__=='__main__':main()

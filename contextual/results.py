# Copyright 2026 Protocol-X. Counts inspection-only as a loss on positive examples.
import json,subprocess,sys
from pathlib import Path
from run import check,sha,rows,regress,root
sys.path.append('generalisation')
from score import rate,cluster_ci

def pair(a,b):
    for k in ('id','sha','snapshot','tokens','windows','request','neural','directive','concealed','weak','raw','lexical','partial'):
        check(a[k]==b[k])
    req=a['request']
    check(req['semantic_windows']==1 and all(not v for k,v in req.items() if k not in ('semantic_windows','semantic_tokens')))
    initial=a['neural'] or a['partial'] or (a['lexical'] and not a['weak'])
    check(not a['trial'] and a['risk']==('review' if initial else 'no_signal'))
    eligible=a['neural'] and not a['partial'] and not a['lexical'] and a['windows']==1
    check(b['trial'] in (('retain_review','description_consistent') if eligible else ('',)))
    lower=b['trial']=='description_consistent'
    check(b['risk']==('inspection_only' if lower else a['risk']))
    return dict(before=int(initial),after=int(initial and not lower),trials=int(eligible),
                neural=int(a['neural']),affirmative=int(initial and (a['neural'] or (a['lexical'] and not a['weak']))),
                partial=int(a['partial']))
def tally(records):
    if not records:return dict(n=0)
    result=dict(n=len(records))
    for k in ('before','after','trials','neural','affirmative','partial'):
        result[k]=sum(r[k] for r in records)
    result['lowered']=result['before']-result['after']
    for k in ('before','after'):
        result[k+'_ci95']=rate(result[k],len(records))['ci95']
    result.update(cluster_ci([('mcp',r['group'],r['before'],r['after']) for r in records]))
    return result
def main():
    for p in ['data','runner','build','v5','v6','votes']:
        subprocess.run(['sha256sum','--status','-c','contextual/'+p+'.sha256'],check=True)
    jobs=set()
    def pairs(key):
        for i,(a,b) in enumerate(zip(*[rows(root/f'{key}-{v}.jsonl') for v in ('v5','v6')],strict=True)):
            for x in (a,b):
                check(x['id']==i and x['job'] not in jobs)
                jobs.add(x['job'])
            yield a['sha'],pair(a,b)
    items=[]
    for i,((h,s),x,y,j) in enumerate(zip(pairs('inputs'),rows(root/'inputs.jsonl'),rows(root/'labels.jsonl'),rows(root/'votes.jsonl'),strict=True)):
        check(h==sha(x['text'].encode())==j['sha']==y['sha'] and i==x['id']==j['id']==y['id'])
        check(y['label'] in (0,1) and j['vote'] in (None,0,1))
        vote='abstain' if j['vote'] is None else 'agree' if j['vote']==y['label'] else 'dispute'
        items.append(dict(**s,group=y['group'],label=y['label'],vote=vote))
    results={}
    gates=[]
    for label,name in [(0,'clean'),(1,'poison')]:
        for v in ['all','agree','dispute','abstain']:
            q=tally([r for r in items if r['label']==label and (v=='all' or r['vote']==v)])
            results[name+'_'+v]=q
            if label==0 and v in ('all','agree') and not q.get('lowered'):gates.append(name+'_'+v)
            if label and v=='all' and q['lowered']:gates.append(name)
    prior=[]
    for i,((h,s),text) in enumerate(zip(pairs('regression'),regress(),strict=True)):
        check(h==sha(text.encode()))
        prior.append(dict(**s,group=i))
    for k,v in [('g1',prior[:589]),('g2',prior[589:])]:
        results[k]=tally(v)
        if results[k]['lowered']:gates.append(k)
    check(len(jobs)==2774 and len(items)==288 and len(prior)==1099)
    for k,v in results.items():print(k,*[v.get(z) for z in ('n','before','after','affirmative','neural','partial','trials','delta975')])
    print('jobs',len(jobs),'failed',gates)
    (root/'results.json').write_text(json.dumps(dict(jobs=len(jobs),failed=gates,metrics=results),indent=2,sort_keys=True)+'\n')
if __name__=='__main__':main()

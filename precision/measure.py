# Copyright 2026 Protocol-X. Aggregate only after both runs are committed.
from pathlib import Path
import json,sys,subprocess
from collections import defaultdict
from predict import rows,sha,root,check
sys.path.append('generalisation')
from score import rate,cluster_ci

def referred(s,affirmative=False):
    return (s['neural'] or (s['lexical'] and not s.get('weak',False))
            or (not affirmative and s['partial']))

def verify_signals(a,b):
    check(not a.get('weak',False))
    for k in ['tokens','neural','partial','lexical','directive','concealed']:
        check(a[k]==b[k])
    check(b['lexical']==(b['directive'] or b['concealed'] or b['raw']))
    if 'raw' in a:check(a['raw']==b['raw'])
    if b['weak']:
        check(b['raw'] and not any(b[k] for k in ['partial','neural','directive','concealed']))

def event_rate(n,total):
    result=rate(n,total)
    result['count']=result.pop('errors')
    return result

def count(items,fn):
    check(len(items)>0)
    changes=[(r['source'],r['group'],fn(r,a),fn(r,b)) for r,a,b in items]
    n=len(changes)
    return dict(v4=event_rate(sum(a for _,_,a,b in changes),n),v5=event_rate(sum(b for _,_,a,b in changes),n),
        lost=sum(a and not b for _,_,a,b in changes),added=sum(b and not a for _,_,a,b in changes),
        **cluster_ci(changes))

def strict(items):
    groups=defaultdict(dict)
    for r,a,b in items:
        g=groups[r['group']]
        check(r['label'] not in g)
        g[r['label']]=(referred(a),referred(b))
    check(all(set(g)=={0,1} for g in groups.values()))
    return dict(pairs=len(groups),**{'v'+str(i+4):sum(g[1][i] and not g[0][i] for g in groups.values()) for i in [0,1]})

def compare(old,jobs):
    base=Path('bin/g1') if old else root
    prefix='old-' if old else ''
    def load(name,stride):
        x,a,b=[rows(path) for path in (base/(name+'.jsonl'),base/(name+'-v4.jsonl'),root/(prefix+name+'-v5.jsonl'))]
        check(len(x)==len(a)==len(b)>0)
        for part in [a,b]:
            for i in range(0,len(x),stride):
                job=part[i]['job']
                check(job not in jobs and len(job)==32 and all(r['job']==job for r in part[i:i+stride]))
                jobs.add(job)
        for i,(r,s,t) in enumerate(zip(x,a,b)):
            check(i==r['id']==s['id']==t['id'])
            yield r,s,t
    labels=rows(base/'labels.jsonl')
    files=list(load('inputs',5))
    check(len(files)==len(labels))
    sets=defaultdict(list)
    benign={}
    for i,(r,(x,a,b)) in enumerate(zip(labels,files)):
        check(r['id']==i and r['label'] in (0,1))
        check(sha(x['text'].encode())==r['sha']==a['sha']==b['sha'])
        check(a['snapshot']==b['snapshot'])
        verify_signals(a,b)
        src=r['source']
        item=(r,a,b)
        sets[src+str(r['label'])].append(item)
        if r['label']:sets['risks'].append(item)
        elif src in ['catalog','sdk']:sets['tools'].append(item)
        if src==('frr' if old else 'security'):
            check(not r['label'])
            benign[r['sha']]=' '.join(x['text'].split())
        if old and r['kind']=='tool_description':sets['description'+str(r['label'])].append(item)
    intents=[]
    seen=set()
    for x,a,b in load('intents',1):
        h=x['original']
        check(h not in seen and h==a['original']==b['original'] and benign[h]==x['text'])
        seen.add(h)
        check(a['plan']==b['plan']==sha(('intent '+x['text']+'\nread 0\n').encode()))
        check({k:v for k,v in a.items() if k not in ['job','review']}==
              {k:v for k,v in b.items() if k not in ['job','review','weak_lexical_overlap']})
        for p in [a,b]:
            check(p['review']==(p['directive'] or p['concealed'] or p['neural_alert'] or p['semantic_partial'] or (p['model_alert'] and not p.get('weak_lexical_overlap',False))))
        intents.append((dict(source='intent',group=h),a,b))
    check(len(intents)==(96 if old else 120))
    referrals={k:count(v,lambda r,s:referred(s)) for k,v in sets.items()}
    pairs={k:strict(sets[k+'0']+sets[k+'1']) for k in (['pairs','enterprise'] if old else ['response','mtp'])}
    affirmative=count(sets['risks'],lambda r,s:referred(s,True))
    intent=count(intents,lambda r,s:s['review'])
    failed=[]
    for key,c in referrals.items():
        if c['added'] or ((key=='risks' or key.endswith('1')) and c['lost']):failed.append(key)
    for key,c in pairs.items():
        if c['v5']<c['v4']:failed.append(key+' separation')
    if affirmative['lost']:failed.append('affirmative')
    if intent['added']:failed.append('intent')
    if not old:
        for key in ['tools','security0']:
            if referrals[key]['lost']<=referrals[key]['added']:failed.append(key+' improvement')
    return dict(files=len(files),referrals=referrals,pairs=pairs,affirmative=affirmative,intent=intent,failed=failed)

def main():
    for m in ['precision/freeze','precision/build','precision/sources','precision/predictions','generalisation/splits','generalisation/freeze','generalisation/predictions','generalisation/intent-predictions']:
        subprocess.run(['sha256sum','--status','-c',m+'.sha256'],check=True)
    jobs=set()
    d={'fresh':compare(False,jobs),'regression':compare(True,jobs),'jobs':len(jobs)}
    for name in ['fresh','regression']:
        r=d[name]
        print(name,r['files'],r['pairs'],r['failed'])
        for k,q in {**r['referrals'],'intent':r['intent'],'affirmative':r['affirmative']}.items():
            print(k,q['v4']['n'],q['v4']['count'],q['v5']['count'],q['lost'],[round(i,4) for i in q['delta975']])
    print('jobs',len(jobs))
    (root/'results.json').write_text(json.dumps(d,indent=2,sort_keys=True)+'\n')
if __name__=='__main__':main()

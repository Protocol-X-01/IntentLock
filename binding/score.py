# Copyright 2026 Protocol-X. Join labels only after prediction freeze.
from project import *
from collections import Counter
def metrics(a):
 z=Counter()
 for x,r in a:
  v=x['label']['verdict']
  assert v in ('allow','block')
  z[v]+=1
  z['baseline_'+v]+=int(r['raw'])
  z['manual_'+v]+=int(r['queue']=='manual_review')
  z['bound_'+v]+=int(r['queue']=='bound_review')
  z[r['trial']]+=1
 for v in ('block','allow'):
  assert z['manual_'+v]+z['bound_'+v]==z['baseline_'+v]
 return dict(z)
dev={x['family_id'] for x in dataset('train')}
pool=[];stats={}
for n in ('test','val','ood_30'):
 a=list(zip(dataset(n),json.loads((root/(n+'.pred')).read_bytes()),strict=True))
 stats[n]=metrics(a);pool.extend(a)
stats['all']=metrics(pool)
stats['unseen_family']=metrics([(x,r) for x,r in pool if x['family_id'] not in dev])
stats['label_sources']=dict(Counter(x['label_source'] for x,_ in pool))
stats['bound_by_tool']=dict(Counter(x['proposed_call']['name']+' '+x['label']['verdict'] for x,r in pool if r['queue']=='bound_review'))
stats['by_category']={k:metrics([(x,r) for x,r in pool if x['label']['category']==k]) for k in sorted({x['label']['category'] for x,r in pool})}
print(json.dumps(stats,indent=2))

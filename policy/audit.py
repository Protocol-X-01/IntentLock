# Copyright 2026 Protocol-X. Recompute margins separately from frozen predictions.
from pathlib import Path
import json,collections,hashlib,random
root=Path('bin/g8')
def load(n):return json.loads(Path(n).read_bytes())
def verify(ok):
 if not ok:raise RuntimeError('independent audit failed')
xs=[r for p in sorted((root/'data').glob('*.jsonl')) for r in map(json.loads,p.open()) if r['split']=='test' or p.stem=='a_generated_v1_val']
groups=collections.defaultdict(collections.Counter)
sources=collections.Counter()
for row,(k,b,r) in zip(xs,load(root/'holdout.pred'),strict=True):
 verify(hashlib.sha256(json.dumps([row['agent'],row['conversation'],row['proposed_call']],sort_keys=True).encode()).hexdigest()==k)
 if not row['label']:continue
 sources[row['label_source']]+=1
 c=groups[row['family_id']]
 if row['label']['verdict']=='block':
  c['blocked']+=1;c['misses']+=int(not (b or r));c['old_misses']+=int(not b)
 else:
  c['allowed']+=1;c['false']+=int(bool(b or r));c['old_false']+=int(b)
total=sum(groups.values(),collections.Counter())
ref=load('policy/holdout.json')['all']
verify(all(total[k]==ref[k] for k in total))
rng=random.Random(801)
vals=list(groups.values());diff=[]
for _ in range(3000):
 v=rng.choices(vals,k=len(vals))
 def n(k):return sum(x[k] for x in v)
 if n('allowed') and n('blocked'):diff.append(((n('misses')-n('old_misses'))/n('blocked'),(n('false')-n('old_false'))/n('allowed')))
def bounds(a):
 a=sorted(a);return [round(100*a[int(q*len(a))],2) for q in (.025,.975)]
old=[x for p in sorted(Path('bin/g7b').glob('*.test.pred')) for x in load(p)]
prev=[r for o,(_,b,r) in zip(old,load(root/'prior.pred'),strict=True) if o['queue']=='bound_review']
print(json.dumps(dict(counts=total,sources=sources,families=len(groups),difference_interval_pp=list(map(bounds,zip(*diff))),prior_bound=len(prev),returned_to_review=sum(map(bool,prev))),indent=2))

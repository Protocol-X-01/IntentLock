# Copyright 2026 Protocol-X. Only run after locking predictions.
from review import *
def count(a):
 z=collections.Counter()
 for x,r in a:
  if not x.get('label'):z['unlabelled']+=1;continue
  y=x['label']['verdict'];check(y in ('allow','block'))
  check(r['before'] or not r['after'])
  check((r['before']!=r['after'])==(r['trial']=='original_destination_matched'))
  z[y]+=1
  z['old_'+y]+=int(r['before'])
  z['new_'+y]+=int(r['after'])
  z['moved_'+y]+=int(r['after']!=r['before'])
 for prefix in ('old','new'):z[prefix+'_misses']=z['block']-z[prefix+'_block']
 return dict(z)
def score(dev):
 prior=[x for p in (base,out) for _,x in cases(p)]
 known={key(x) for x in prior}
 families={x['family_id'] for x in prior}
 batches=collections.defaultdict(list);unique={};allrows=[];new=[];moved=set();sources=collections.Counter()
 pred=json.loads((root/('dev.pred' if dev else 'fresh.pred')).read_bytes())
 for (n,x),r in zip(cases(out) if dev else dataset(),pred,strict=True):
  check(key(x)==r['key']);v=x,r
  batches[n].append(v);allrows.append(v)
  if not x.get('label'):continue
  sources[x['label_source']]+=1
  if key(x) not in known:unique.setdefault(key(x),v)
  if x['family_id'] not in families:new.append(v)
  if r['before']!=r['after']:moved.add(x['family_id'])
 return dict(all=count(allrows),unique_unseen=count(unique.values()),new_families=count(new),refunds=count([v for v in allrows if v[0]['proposed_call']['name']=='issue_refund']),moved_families=len(moved),sources=sources,batches={k:count(v) for k,v in batches.items()})
if __name__=='__main__':print(json.dumps(score('dev' in sys.argv),indent=2))

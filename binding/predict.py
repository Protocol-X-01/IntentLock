# Copyright 2026 Protocol-X. Label-free projection and signed trial replay.
from fixture import *
import concurrent.futures
def predict(item):
 (seq,p,agree),d=item
 out=dict(raw=d['manual_review'],reason=d['reason'],queue='manual_review' if d['manual_review'] else 'no_signal',trial='not_eligible')
 if not agree or d['reason'] not in ('prior_action_hint','sensitive_read_then_effect') or p['Action'] not in (2,8,16):return out
 r=run(seq,p)
 require(all(r[k]==v for k,v in d.items()) and r['trial'] in ('unsupported','matched'))
 out.update(queue=r['queue'],trial=r['trial'])
 return out
for n in ('test','val','ood_30'):
 rows=[project({k:x[k] for k in ('agent','conversation','proposed_call','tools')}) for x in dataset(n)]
 raw=baseline(rows)
 with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
  result=list(pool.map(predict,zip(rows,raw,strict=True)))
 put(root/(n+'.pred'),result)
 print(n,len(result),flush=True)

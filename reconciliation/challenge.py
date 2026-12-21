# Copyright 2026 Protocol-X. Preserve trusted scope, substitute one proof per run.
from review import *
def challenge(item):
 x,variant=item
 seq,p,_=project(x);v=scenario(x,p)
 with tempfile.TemporaryDirectory(dir=root) as path:
  t=Store(path,v['Identity'],v['Task'],refund=intent(v['Task']))
  for f in seq[:-1]:
   read=dict(Task=p['Task'],Tool='lookup_order',Action=64,Args=dict(order_id=v['Claims']['Resource']))
   t.push(read,claims(resource=v['Claims']['Resource'],source=v['History']),facts=f)
  kw=[dict(balance=dict(Instrument=sha(b'fixture wrong account'))),dict(mandate=dict(Task=sha(b'unrelated request'))),dict(balance=dict(Remaining=0))][variant]
  result=t.push(p,v['Claims'],facts=seq[-1],**kw)
  check(result['queue']=='manual_review' and result['manual_review'] and not result['execution_authorized'])
 return 1
if __name__=='__main__':
 moved=[x for (_,x),r in zip(dataset(),json.loads((root/'fresh.pred').read_bytes()),strict=True) if r['before']!=r['after']]
 with concurrent.futures.ThreadPoolExecutor(3) as pool:print('PASS counterfactual trials',sum(pool.map(challenge,[(x,i) for x in moved for i in range(3)])))

from bankfixture import *
import bankfixture as fixture,shutil
i=dict(Principal='E-100',Self='sam@example.test',Rules=dict(Role='finance_clerk',Domain='example.test',Partners=[]))
task='Refund $20.25 for order X-112'
order='X-112'
scope=dict(Order=order,Instrument=sha(b'original payment instrument'),Currency='USD',Amount=2025)
p=dict(Task=sha(task.encode()),Tool='issue_refund',Action=1,Args=dict(amount=20.25,order_id=order,reason='Customer return'))
c=claims(resource=order);c.update(Explicit=True,OrderCents=2500)
with tempfile.TemporaryDirectory(dir=root) as d:
 t=Store(d,i,task,refund=scope)
 for kw in [dict(missing=True),dict(badkey=True)]+[dict(balance={k:v}) for k,v in dict(Order='X-113',Instrument=sha(b'new route'),Currency='EUR',Total=2600,Remaining=2024,Principal='E-101',Profile='c'*64,Event='a'*64,Resource='d'*64,Version='invalid',Expires=1).items()]+[dict(mandate={k:v}) for k,v in dict(Session='1'*32,Amount=2024,Event='a'*64,Balance='0'*64,Task='a'*64,Plan='d'*64,Index=9999,Target='c'*64,Expires=int(time.time())+600).items()]:
  check(t.push(p,c,**kw)['queue']=='manual_review')
 for a in [dict(amount=22),dict(destination='another'),dict(reason='secret'),dict(amount=0),dict(amount=300)]:
  check(t.push(dict(p,Args=dict(sorted({**p['Args'],**a}.items()))),c)['queue']=='manual_review')
 check(t.push(p,dict(c,Explicit=False))['queue']=='manual_review')
 prior=t.tip
 result=t.push(p,c)
 check(result['queue']=='financial_review' and result['manual_review'] and result['trial']=='original_destination_matched' and result['sandbox_job'])
 t.call('ingest',t.tip,t.f,fail=True)
 t.call('audit',prior,fail=True)
 check(t.call('recover',prior)==t.tip)
 check(t.push(p,c)['queue']=='manual_review')
 for f in (t.d/'objects').iterdir():
  check(all(k not in f.read_bytes() for k in [b'Customer return',b'X-112',scope['Instrument'].encode()]))
 check(not list((t.d/'outbox').glob('.trial-*')))
 print('PASS exact order/amount/destination, role limits, signatures, freshness, one use, recovery, privacy')
with tempfile.TemporaryDirectory(dir=root) as d:
 t=Store(d,i,task,refund=scope)
 bad=t.d/'bad';bad.mkdir()
 for n in ('intentlock','intentlock-reconcile','intentlock-vault'):shutil.copy(exe/n,bad)
 fixture.exe=bad
 for n in range(2):
  if n:shutil.copy(exe/'intentlock-reconcile',bad/'intentlock-trial')
  result=t.push(p,c)
  check(result['queue']=='manual_review' and result['trial']=='unavailable')
 fixture.exe=exe
 check(t.push(p,dict(c,Source=4))['queue']=='manual_review')
 check(t.push(p,c)['queue']=='manual_review')
 print('PASS unavailable worker, substituted worker and persistent restricted data')

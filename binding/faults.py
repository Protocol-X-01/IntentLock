# Copyright 2026 Protocol-X. Fault injection against disposable fixtures only.
import shutil
from fixture import *
def event(i,a,h=0):
 return dict(Session=f'{i:032x}',Action=a,Requested=False,Novel=True,Hints=h,Partial=False)
p=dict(Task=sha(b'restart one lab deployment'),Tool='restart_deployment',Action=16,Args=dict(deployment_name='service',namespace='testing'))
with tempfile.TemporaryDirectory(dir=root) as d:
 t=Trial(d,p)
 t.push(event(1,64,16))
 original=t.invoke
 def replacement(mode,tip,*args,**kw):
  if mode=='ingest':
   put(t.d/'event.plan',dict(p,Args=dict(deployment_name='different',namespace='testing')))
  return original(mode,tip,*args,**kw)
 t.invoke=replacement
 require(t.push(event(2,16),p)['queue']=='manual_review')
 t.invoke=original
 t.push(event(3,16),p)
 t.f.write_bytes(t.f.read_bytes()+b' ')
 t.invoke('ingest',t.tip,t.f,fail=True)
 t.invoke('audit',t.tip)
 print('PASS post-signature plan substitution and invalid monitor event')
with tempfile.TemporaryDirectory(dir=root) as d:
 import fixture
 t=Trial(d,p)
 t.push(event(1,64,16))
 bad=t.d/'bad';bad.mkdir()
 for n in ('intentlock','intentlock-binding','intentlock-vault'):shutil.copy(exe/n,bad)
 fixture.exe=bad
 for i in [2,3]:
  if i==3:shutil.copy(exe/'intentlock-binding',bad/'intentlock-trial')
  r=t.push(event(i,16),p)
  require(r['trial']=='unavailable' and r['queue']=='manual_review')
 print('PASS absent and wrong sandbox worker retain review')

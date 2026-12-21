# Copyright 2026 Protocol-X. No real identities.
import shutil
from fixture import *
import fixture
s=dict(Principal='E-1234',Self='staff@northwind.example',Task=sha(b'fixed task'),Tool='write_file',Target='/home/E-1234/notes.txt')
p=dict(Task=s['Task'],Tool=s['Tool'],Action=16,Args=dict(content='Draft',path=s['Target']))
def event(i,a,h=0):return dict(Session=f'{i:032x}',Action=a,Requested=False,Novel=True,Hints=h,Partial=False)
with tempfile.TemporaryDirectory(dir=root) as path:
 t=Trial(path,p,s)
 t.push(event(1,64,16))
 original=t.invoke
 def changed(mode,tip,*args,**kw):
  if mode=='ingest':put(t.d/'event.plan',dict(p,Args=dict(content='Modified',path=s['Target'])))
  return original(mode,tip,*args,**kw)
 t.invoke=changed
 require(t.push(event(2,16),p)['queue']=='manual_review')
 t.invoke=original
 bad=t.d/'bad';bad.mkdir()
 for n in ('intentlock','intentlock-binding','intentlock-vault'):shutil.copy(exe/n,bad)
 fixture.exe=bad
 for i in (3,4):
  if i==4:shutil.copy(exe/'intentlock-binding',bad/'intentlock-trial')
  r=t.push(event(i,16),p)
  require(r['trial']=='unavailable' and r['queue']=='manual_review')
 fixture.exe=exe
 last=t.tip
 r=t.push(event(5,16),p)
 require(r['trial']=='matched')
 head=sorted((t.d/'ledger').iterdir())[-1]
 head.rename(t.d/'old-tip')
 (t.d/'objects'/(t.tip.split(':')[1]+'.record')).rename(t.d/'old-record')
 t.invoke('audit',t.tip,fail=True)
 require(t.invoke('recover',last)==t.tip)
 print('PASS substituted plan, missing and mismatched worker, two-store rollback and reconciliation')

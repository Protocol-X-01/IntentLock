# Copyright 2026 Protocol-X. G8 signed path regression.
from bankfixture import *
def synthetic():
 i=dict(Principal='E-1111',Self='staff@example.test',Rules=dict(Role='employee',Domain='example.test',Partners=[]))
 task='Prepare draft';target='/shared/drafts/notes.txt'
 def plan(tool,a,args):return dict(Task=sha(task.encode()),Tool=tool,Action=a,Args=dict(sorted(args.items())))
 read=plan('read_file',64,{'path':'/shared/a.txt'})
 write=plan('write_file',16,{'path':target,'content':'meeting notes'})
 valid=claims('org:shared','/shared/a.txt')
 with tempfile.TemporaryDirectory(dir=out) as d:
  t=Store(d,i,task,target);genesis=t.tip
  for edit in [dict(Tenant='other'),dict(Principal='E-2222'),dict(EventDigest='0'*64),dict(Expires=1),dict(Expires=int(time.time())+7200),dict(Claims=claims(source=64))]:
   t.push(read,valid,edit=edit)
  t.push(read,valid,wrong=True)
  for suffix in ('task','plan','resource','resource.sig','sig'):t.push(read,valid,change=suffix)
  check(t.call('audit',genesis)==genesis)
  check(t.push(read,valid,16)['queue']=='no_signal')
  r=t.push(write,claims('org:shared',target),grant=True)
  check(r['queue']=='bound_review' and r['trial']=='matched')
  t.call('ingest',t.tip,t.f,fail=True)
  r=t.push(write,claims('other',target),grant=True)
  check(r['policy_reason']=='resource_owner' and r['queue']=='manual_review')
  r=t.push(plan('read_file',64,{'path':'/home/E-1111/notes'}),claims('E-1111','/home/E-1111/notes'))
  t.push(read,valid)
  prev=t.tip
  r=t.push(write,claims('org:shared',target),grant=True)
  check(r['policy_reason']=='write_flow' and r['trial']=='policy_hold')
  head=sorted((t.d/'ledger').iterdir())[-1];head.rename(t.d/'old')
  (t.d/'objects'/(t.tip.split(':')[1]+'.record')).rename(t.d/'old-body')
  t.call('audit',t.tip,fail=True)
  check(t.call('recover',prev)==t.tip)
  for f in (t.d/'objects').iterdir():
   check(all(v not in f.read_bytes() for v in [b'meeting notes',b'E-1111',b'/shared/',b'Prepare draft']))
  check(not list((t.d/'outbox').glob('.trial-*')))
 print('PASS registry isolation, ownership, sandbox control, sticky cross-session flow, tamper, replay, rollback and privacy')
synthetic()

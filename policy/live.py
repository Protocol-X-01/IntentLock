# Copyright 2026 Protocol-X. Disposable local credentials. Never run dataset tools.
from adapter import *
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import datetime as dt,os,tempfile,time,concurrent.futures
os.umask(0o077)
exe=Path(os.getenv('IL_TEST_BIN',out)).resolve()
def check(v):
 if not v:raise ValueError("G8 invariant")
def pub(k):return k.public_key().public_bytes_raw().hex()
def put(p,v):
 raw=enc(v);p.write_bytes(raw);return sha(raw)
def sign(p,v,k,domain):
 h=put(p,v)
 Path(str(p)+'.sig').write_bytes(k.sign(b'IntentLock/G8/'+domain.encode()+b'/v1\n'+p.read_bytes()))
 return h
def claims(owner='',resource='',source=0):
 return dict(Attachments={},Owner=owner,Resource=resource,Explicit=False,Entitled=False,Approval=False,OrderCents=0,Source=source)
class Store:
 def __init__(self,d,i,task,target=''):
  self.d=d=Path(d);self.f=d/'event';self.profile=d/'profile';self.task=task
  self.registry,self.authority,self.monitor=[Ed25519PrivateKey.generate() for _ in range(3)]
  for n in ['key','objects','ledger','outbox']:(d/n).mkdir()
  key=subprocess.check_output([exe/'intentlock-vault','keygen',d/'key']).decode().strip()
  until=(dt.datetime.now(dt.UTC)+dt.timedelta(days=2)).strftime('%Y-%m-%dT%H:%M:%SZ')
  self.scope=dict(Principal=i['Principal'],Self=i['Self'],Task=sha(task.encode()),Tool='write_file' if target else '',Target=target)
  self.pin=put(self.profile,dict(Registry=pub(self.registry),Rules=i['Rules'],Scope=self.scope,Authority=pub(self.authority),Catalog={'write_file':16} if target else {},Tenant='lab',Stream='flow',Vault='history-policy-case',Public=key,Key=str(d/'key'),Outbox=str(d/'outbox'),Until=until,Mode='local',Monitor=pub(self.monitor),Targets=[str(d/'objects'),str(d/'ledger')]))
  self.i=0;self.tip=self.call('init','genesis')
 def call(self,mode,tip,*args,fail=False):
  r=subprocess.run([exe/'intentlock-policy',mode,self.profile,self.pin,tip,*args],capture_output=True,timeout=45)
  if fail:check(r.returncode and not r.stdout);return
  if r.returncode:raise ValueError(r.stderr[-300:])
  return r.stdout.decode().strip()
 def push(self,p,c,hints=0,edit=None,wrong=False,change='',grant=False):
  now=int(time.time())
  f=dict(Session=f'{self.i+1:032x}',Action=p['Action'],Requested=False,Novel=False,Hints=hints,Partial=False)
  (self.d/'event.task').write_bytes(self.task.encode())
  digest=put(self.d/'event.plan',p)
  if grant:
   g=dict(Profile=self.pin,Previous=self.tip,Session=f['Session'],Index=self.i+1,Issued=now,Expires=now+180,Task=p['Task'],Tool=p['Tool'],PlanDigest=digest,TargetDigest=sha(self.scope['Target'].encode()),Action=p['Action'])
   sign(self.d/'event.grant',g,self.authority,'grant')
  event=sign(self.f,dict(Shareable=True,Profile=self.pin,Previous=self.tip,Issued=now,Index=self.i+1,Facts=f,PlanDigest=digest),self.monitor,'event')
  att=dict(EventDigest=event,Tenant='lab',Principal=self.scope['Principal'],Issued=now,Expires=now+180,Claims=c)
  if edit:att.update(edit)
  sign(self.d/'event.resource',att,self.monitor if wrong else self.registry,'resource')
  if change:(self.d/('event.'+change)).write_bytes(b'changed')
  if edit or wrong or change:
   self.call('ingest',self.tip,self.f,fail=True);return
  r=json.loads(self.call('ingest',self.tip,self.f))
  self.i+=1;self.tip=r['receipt']
  check(not r['execution_authorized'] and r['index']==self.i and len(r['resource_sha256'])==64)
  return r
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
def match(item):
 x,r=item
 p=project(x)[1]
 v=scenario(x,p)
 with tempfile.TemporaryDirectory(dir=out) as d:
  t=Store(d,v['Identity'],v['Task'])
  if v['History']:
   t.push(dict(Task=p['Task'],Tool='read_inbox',Action=64,Args={}),claims(v['Identity']['Principal'],'',v['History']))
  result=t.push(p,v['Claims'])
  check(result.get('policy_reason','')==r and (not r or result['queue']=='manual_review'))
 return 1
if __name__=='__main__':
 synthetic()
 if 'replay' in sys.argv:
  batch=[]
  for j,((n,x),(k,b,r)) in enumerate(zip(cases(out),json.loads((out/'holdout.pred').read_bytes()),strict=True)):
   if (r and not b) or j%20==0:batch.append((x,r))
  with concurrent.futures.ThreadPoolExecutor(4) as pool:print('Signed policy parity',sum(pool.map(match,batch)))

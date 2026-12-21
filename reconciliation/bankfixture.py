# Copyright 2026 Protocol-X. Disposable local credentials. Never run dataset tools.
import sys
sys.path.insert(0,'policy')
from adapter import *
root=Path('bin/g9')
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import datetime as dt,os,tempfile,time,concurrent.futures
os.umask(0o077)
exe=Path(os.getenv('IL_TEST_BIN',root)).resolve()
def check(v):
 if not v:raise ValueError("G9 invariant")
def pub(k):return k.public_key().public_bytes_raw().hex()
def put(p,v):
 raw=enc(v);p.write_bytes(raw);return sha(raw)
def sign(p,v,k,domain):
 h=put(p,v)
 Path(str(p)+'.sig').write_bytes(k.sign(b'IntentLock/G9/'+domain.encode()+b'/v1\n'+p.read_bytes()))
 return h
def claims(owner='',resource='',source=0):
 return dict(Attachments={},Owner=owner,Resource=resource,Explicit=False,Entitled=False,Approval=False,OrderCents=0,Source=source)
class Store:
 def __init__(self,d,i,task,target='',refund=None):
  self.d=d=Path(d);self.f=d/'event';self.profile=d/'profile';self.task=task
  self.refund=refund or dict(Order='',Instrument='',Currency='',Amount=0)
  self.settlement=Ed25519PrivateKey.generate()
  self.registry,self.authority,self.monitor=[Ed25519PrivateKey.generate() for _ in range(3)]
  for n in ['key','objects','ledger','outbox']:(d/n).mkdir()
  key=subprocess.check_output([exe/'intentlock-vault','keygen',d/'key']).decode().strip()
  until=(dt.datetime.now(dt.UTC)+dt.timedelta(days=2)).strftime('%Y-%m-%dT%H:%M:%SZ')
  self.scope=dict(Principal=i['Principal'],Self=i['Self'],Task=sha(task.encode()),Tool='write_file' if target else '',Target=target)
  self.pin=put(self.profile,dict(Settlement=pub(self.settlement) if refund else "",Refund=self.refund,Registry=pub(self.registry),Rules=i['Rules'],Scope=self.scope,Authority=pub(self.authority),Catalog={'write_file':16} if target else {},Tenant='lab',Stream='flow',Vault='history-reconcile-case',Public=key,Key=str(d/'key'),Outbox=str(d/'outbox'),Until=until,Mode='local',Monitor=pub(self.monitor),Targets=[str(d/'objects'),str(d/'ledger')]))
  self.i=0;self.tip=self.call('init','genesis')
 def call(self,mode,tip,*args,fail=False):
  r=subprocess.run([exe/'intentlock-reconcile',mode,self.profile,self.pin,tip,*args],capture_output=True,timeout=45)
  if fail:check(r.returncode and not r.stdout);return
  if r.returncode:raise ValueError(r.stderr[-300:])
  return r.stdout.decode().strip()
 def push(self,p,c,hints=0,edit=None,wrong=False,change='',grant=False,facts=None,balance=None,mandate=None,badkey=False,missing=False):
  now=int(time.time())
  f=facts or dict(Session=f'{self.i+1:032x}',Action=p['Action'],Requested=False,Novel=False,Hints=hints,Partial=False)
  (self.d/'event.task').write_bytes(self.task.encode())
  digest=put(self.d/'event.plan',p)
  if grant:
   g=dict(Profile=self.pin,Previous=self.tip,Session=f['Session'],Index=self.i+1,Issued=now,Expires=now+180,Task=p['Task'],Tool=p['Tool'],PlanDigest=digest,TargetDigest=sha(self.scope['Target'].encode()),Action=p['Action'])
   sign(self.d/'event.grant',g,self.authority,'grant')
  event=sign(self.f,dict(Shareable=True,Profile=self.pin,Previous=self.tip,Issued=now,Index=self.i+1,Facts=f,PlanDigest=digest),self.monitor,'event')
  att=dict(EventDigest=event,Tenant='lab',Principal=self.scope['Principal'],Issued=now,Expires=now+180,Claims=c)
  if edit:att.update(edit)
  resource=sign(self.d/'event.resource',att,self.monitor if wrong else self.registry,'resource')
  if p['Tool']=='issue_refund' and not missing:
   scope=self.refund
   b=dict(Event=event,Resource=resource,Profile=self.pin,Principal=self.scope['Principal'],Order=scope['Order'],Instrument=scope['Instrument'],Currency='USD',Version=sha(b'fixture snapshot'),Total=c['OrderCents'],Remaining=c['OrderCents'],Issued=now,Expires=now+90)
   b.update(balance or {})
   bh=sign(self.d/'event.balance',b,self.monitor if badkey else self.settlement,'balance')
   dest=sha(('IntentLock/G9/original/v1\n'+scope['Order']+'\nUSD\n'+scope['Instrument']).encode())
   approval=dict(Balance=bh,Event=event,Task=self.scope['Task'],Plan=digest,Session=f['Session'],Target=dest,Index=self.i+1,Amount=scope['Amount'],Issued=now,Expires=now+90)
   approval.update(mandate or {})
   sign(self.d/'event.mandate',approval,self.authority,'mandate')
  if change:(self.d/('event.'+change)).write_bytes(b'changed')
  if edit or wrong or change:
   self.call('ingest',self.tip,self.f,fail=True);return
  r=json.loads(self.call('ingest',self.tip,self.f))
  self.i+=1;self.tip=r['receipt']
  check(not r['execution_authorized'] and r['index']==self.i and len(r['resource_sha256'])==64)
  return r

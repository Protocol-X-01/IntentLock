# Copyright 2026 Protocol-X. Disposable study identities only.
import os,datetime as dt,time,tempfile
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from project import *
os.umask(0o077)
exe=Path(os.getenv("IL_TEST_BIN",root)).resolve()
def require(v):
 if not v:raise ValueError('fixture invariant')
def pub(k):return k.public_key().public_bytes_raw().hex()
def put(p,x):
 raw=enc(x);p.write_bytes(raw);return sha(raw)
def signed(p,x,key,domain):
 put(p,x)
 Path(str(p)+'.sig').write_bytes(key.sign(b'IntentLock/G7/'+domain.encode()+b'/v1\n'+p.read_bytes()))
def target_hash(args):
 return sha(enc({k:v for k,v in sorted(args.items()) if re.search(r'recipient|email|url|domain|destination|endpoint|^to$|principal|phone_number|^user$|^channel$|(_id|_name|_reference)$|^namespace$',k) and not re.search('approval|confirmation',k)}))
class Trial:
 def __init__(self,d,plan):
  self.d=Path(d)
  self.f=self.d/'event'
  self.profile=self.d/'profile'
  for n in ('key','out','objects','ledger'):(self.d/n).mkdir()
  self.monitor=Ed25519PrivateKey.generate()
  self.authority=Ed25519PrivateKey.generate()
  public=subprocess.check_output([exe/'intentlock-vault','keygen',self.d/'key']).decode().strip()
  until=(dt.datetime.now(dt.UTC)+dt.timedelta(hours=2)).strftime('%Y-%m-%dT%H:%M:%SZ')
  self.pin=put(self.profile,dict(Authority=pub(self.authority),Catalog={plan['Tool']:plan['Action']},Tenant='lab',Stream='trial',Vault='history-bind-test',Public=public,Key=str(self.d/'key'),Outbox=str(self.d/'out'),Until=until,Mode='local',Monitor=pub(self.monitor),Targets=[str(self.d/'objects'),str(self.d/'ledger')]))
  self.tip=self.invoke('init','genesis')
  self.i=0
 def invoke(self,mode,tip,*args,fail=False):
  r=subprocess.run([exe/'intentlock-binding',mode,self.profile,self.pin,tip,*args],capture_output=True,timeout=45)
  if fail:require(r.returncode and not r.stdout);return
  if r.returncode:raise ValueError(r.stderr[-240:])
  return r.stdout.decode().strip()
 def push(self,f,p=None,edit=None,wrong=False):
  now=int(time.time());h=''
  if p:
   h=put(self.d/'event.plan',p)
   g=dict(Profile=self.pin,Previous=self.tip,Session=f['Session'],Index=self.i+1,Issued=now,Expires=now+180,Task=p['Task'],Tool=p['Tool'],PlanDigest=h,TargetDigest=target_hash(p['Args']),Action=p['Action'])
   if edit:g.update(edit)
   signed(self.d/'event.grant',g,self.monitor if wrong else self.authority,'grant')
  signed(self.f,dict(Profile=self.pin,Previous=self.tip,Issued=now,Index=self.i+1,Facts=f,PlanDigest=h),self.monitor,'event')
  r=json.loads(self.invoke('ingest',self.tip,self.f))
  self.tip=r['receipt'];self.i+=1
  require(not r['execution_authorized'] and r['index']==self.i and not list((self.d/'out').glob('.trial-*')))
  return r
def run(seq,p):
 with tempfile.TemporaryDirectory(dir=root) as d:
  t=Trial(d,p)
  for f in seq[:-1]:t.push(f)
  r=t.push(seq[-1],p)
  require(t.invoke('audit',t.tip)==t.tip)
  return r

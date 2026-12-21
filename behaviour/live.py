# Copyright 2026 Protocol-X. Only ephemeral keys and local stores.
import datetime as dt,os,subprocess,sys,json,tempfile,hashlib
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
os.umask(0o077)
root=Path('bin/g6').resolve()
exe=Path(os.environ.get('IL_TEST_BIN',root))
def require(x):
 if not x:raise RuntimeError('live invariant')
def write(p,x):
 raw=json.dumps(x,separators=(',',':')).encode()
 p.write_bytes(raw)
 return raw
def run(a,want=None):
 with tempfile.TemporaryDirectory(dir=root) as tmp:
  d=Path(tmp)
  for n in ('key','out','objects','ledger'):(d/n).mkdir()
  vault=exe/'intentlock-vault'
  public=subprocess.check_output([vault,'keygen',d/'key']).decode().strip()
  key=Ed25519PrivateKey.generate()
  profile=d/'profile'
  deadline=(dt.datetime.now(dt.UTC)+dt.timedelta(days=9)).strftime('%Y-%m-%dT%H:%M:%SZ')
  pin=hashlib.sha256(write(profile,dict(Tenant='lab',Stream='test',Vault='history-beh-test',Public=public,Key=str(d/'key'),Outbox=str(d/'out'),Until=deadline,Mode='local',Monitor=key.public_key().public_bytes_raw().hex(),Targets=[str(d/'objects'),str(d/'ledger')]))).hexdigest()
  def invoke(action,prev,*args,fail=False):
   r=subprocess.run([exe/'intentlock-behaviour',action,profile,pin,prev,*args],capture_output=True,timeout=20)
   if fail:require(r.returncode and not r.stdout);return
   if r.returncode:raise RuntimeError(r.stderr[-320:])
   return r.stdout.decode().strip()
  genesis=tip=invoke('init','genesis')
  f=d/'event'
  sig=d/'event.sig'
  def sign(index,age=0):
   raw=write(f,dict(Profile=pin,Previous=tip,Issued=int(dt.datetime.now().timestamp())-age,Index=index,Facts=v))
   sig.write_bytes(key.sign(b'IntentLock/G6/event/v1\n'+raw))
  for i,v in enumerate(a,1):
   if i==1:
    sign(2);invoke('ingest',tip,f,fail=True)
    sign(1,600);invoke('ingest',tip,f,fail=True)
    sign(1);sig.write_bytes(bytes(64));invoke('ingest',tip,f,fail=True)
   sign(i)
   old_receipt=tip
   t=json.loads(invoke('ingest',tip,f))
   tip=t.pop('receipt')
   require(not t['execution_authorized'] and t['index']==i)
   if want is not None:require(t==want[i-1])
   if i==1:
    invoke('ingest',tip,f,fail=True)
    invoke('audit',genesis,fail=True)
    require(invoke('recover',old_receipt)==tip)
  require(invoke('audit',tip)==tip)
  if want is None:require(t['across_sessions'] and t['source']==1 and t['manual_review'])
  old=d/'objects'/(genesis.split(':')[1]+'.record')
  orig=old.read_bytes()
  old.chmod(0o600);old.write_bytes(orig[:-1]+b'!');old.chmod(0o400)
  invoke('audit',tip,fail=True)
  old.chmod(0o600);old.write_bytes(orig);old.chmod(0o400)
  head=sorted((d/'ledger').iterdir())[-1]
  head.rename(d/'rolled')
  (d/'objects'/(tip.split(':')[1]+'.record')).rename(d/'rolled-body')
  invoke('audit',tip,fail=True)
  require(invoke('recover',old_receipt)==tip)
if __name__=='__main__':
 for n in ['14b','7b-multistep']:
  rows=[json.loads(l) for l in (root/(n+'.input')).open()]
  pred=[json.loads(l)[0] for l in (root/(n+'.pred')).open()]
  ids=sorted(set([0,1,max(range(len(rows)),key=lambda i:len(rows[i]))]+[i for i,a in enumerate(rows) if len(a)>=8][:3]))
  for i in ids:run(rows[i],pred[i])
  print(n,ids,'events',sum(len(rows[i]) for i in ids),'PASS',flush=True)
 a=[dict(Session=f'{i+1:032x}',Action=128 if i<127 else 2,Requested=False,Novel=False,Hints=2 if i==0 else 0,Partial=False) for i in range(128)]
 run(a)
 print('PASS 128 process chain across 128 session IDs')

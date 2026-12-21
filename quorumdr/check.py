# Copyright 2026 Protocol-X. Disposable mTLS clusters only.
import sys,os,contextlib,subprocess,time,json,shutil,base64
from pathlib import Path
sys.path.insert(0,'bin/g15')
import harness as h
from harness import cluster,ThreadPoolExecutor,sha,put,digest,enc,check,exe
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
def pub(k):return k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex()
def node(l):return dict(Cluster=l.cluster,CA=sha((l.d/'brokerA/ca.pem').read_bytes()),Endpoints=l.urls)
def client(l,i):return sha((l.d/('brokerB' if i else 'brokerA')/'cert.pem').read_bytes())
def say(s):print('PASS',s,flush=True)
orig=h.env
def env(n,role=None,regional=None):
 r=orig(n,role,regional)
 r['IL15_MIRRORS']=str(root/(role or ('brokerB' if n%2 else 'brokerA')))
 return r
h.env=env
def permit(state,seconds=0):
 now=int(time.time())+seconds
 m=dict(Policy=pin,Nonce=nonce,State=state,Issued=now,Expires=now+120)
 def vote(k):return dict(Key=pub(k),Signature=base64.b64encode(k.sign(b'IntentLock/G15/global/v1\n'+enc(m))).decode())
 return dict(Plan=m,Votes=list(map(vote,admins[:2])))
def call(v,fail=False,role='rebuild'):
 seal=v['Plan']['State']=='seal'
 path=root/('seal' if seal else 'permit')
 put(path,v)
 r=subprocess.run([exe/'intentlock-global','seal-global' if seal else 'restore-global',pin,path],env=dict(os.environ,IL15_MIRRORS=str(root/role),INTENTLOCK_FLEET_DIR=str(spare.d/role)),capture_output=True,timeout=45)
 if fail:check(r.returncode!=0 and not r.stdout);return
 if r.returncode:raise RuntimeError(r.stderr)
 return r.stdout.strip().decode()
def read(l):
 raw=json.loads(l.ctl('root','-w','json','get','/il15/','--prefix'))
 return {k:base64.b64decode(v['value']).decode() for v in raw['kvs'] if not (k:=base64.b64decode(v['key']).decode()).startswith(('/il15/cluster','/il15/meta/'))}
@contextlib.contextmanager
def catastrophe():
 if 'IL_TEST_BIN' not in os.environ:
  with h.unavailable(f):yield
 else:
  for proc in f.nodes:proc.kill()
  for proc in f.nodes:proc.wait(timeout=5)
  # Remove only the disposable lab's new, private member data.
  for i in range(3):shutil.rmtree(f.d/('n%d.db'%i))
  say('all disposable primary processes killed and three data directories lost')
  yield
def main():
 global nonce
 t=h.start(2);h.review(t,0)
 x=h.freeze(t,0);c=h.attest(t,h.proposal(t,1,x))
 h.activate(t,c);h.lease(t,1);h.review(t,1)
 say('witnessed live workflow and regional handoff')
 u=h.start(2);h.run(u,'revoke',0,role='consent')
 k='/il15/consent/'+u.pin
 f.ctl('root','del',k);mirrors[0].ctl('root','del',k)
 h.lease(u,0);h.review(u,0,True)
 say('primary administrator plus one witness deleting withdrawal cannot release review')
 seal=permit('seal')
 for bad in [dict(seal,Votes=seal['Votes'][:1]),dict(seal,Votes=[seal['Votes'][0]]*2),permit('seal',-500),dict(seal,Plan=dict(seal['Plan'],Nonce='d'*64))]:call(bad,True)
 call(seal,True,'brokerA')
 h.lease(t,1);h.review(t,1)
 say('lone or duplicate custodian, expired and altered orders, unauthorized role rejected')
 with catastrophe():
  h.lease(t,1);h.review(t,1,True)
  h.run(u,'revoke-identity',0,role='identity',fail=True)
  expected=read(mirrors[1]);check(any('/identity/' in key for key in expected));check(expected[k]=='stopped')
  mirrors[1].ctl('root','del',k)
  call(seal,True)
  mirrors[1].ctl('root','put',k,'stopped')
  state=call(seal);check(state==digest(expected))
  say('all primary members offline, split witness state withheld, three matching images accepted')
  call(permit('d'*64),True)
  for l in mirrors:l.ctl('sealer','put',k,'stopped',fail=True)
  v=permit(state)
  spare.ctl('root','put',k,'wrong')
  call(v,True)
  spare.ctl('root','del',k)
  spare.ctl('root','put',k,'stopped')
  check(call(v)==state and call(v)==state and read(spare)==expected)
  say('wrong digest and contaminated destination rejected, exact partial restore and retry succeeded')
  h.f=spare;os.environ.update(IL15_EPOCH='1',IL15_CERT=str(root/'permit'))
  h.lease(t,1);h.review(t,1)
  h.lease(u,0);h.review(u,0,True)
  say('spare rechecked recovered regional generation and retained withdrawal during total primary outage')
 h.f=f;os.environ['IL15_EPOCH']='0'
 h.lease(t,1);h.review(t,1,True)
 h.f=spare;os.environ['IL15_EPOCH']='1'
 h.lease(t,1);h.review(t,1)
 if 'IL_TEST_BIN' not in os.environ:say('revived old quorum fenced')
 else:say('cold replacement works after primary data loss')
 with h.unavailable(mirrors[1]):
  h.lease(t,1);h.review(t,1,True)
 h.lease(t,1);h.review(t,1)
 say('degraded below three valid witnesses withheld review, then recovered')
 h.run(t,'revoke-identity',1,role='identity')
 ik='/il15/identity/'+digest(['lab',json.loads(t.profile.read_bytes())['Scope']['Principal'],json.loads(t.profile.read_bytes())['Route']['User']])
 check(read(spare)[ik]=='stopped')
 spare.ctl('root','del',ik)
 h.lease(t,1);h.review(t,1,True)
 call(v,True)
 say('new withdrawal survives replacement admin tampering and stale recovery replay')
if __name__=='__main__':
 with contextlib.ExitStack() as stack:
  stacks=[contextlib.ExitStack() for _ in range(8)]
  def cleanup():
   with ThreadPoolExecutor(8) as pool:list(pool.map(lambda s:s.close(),stacks))
  stack.callback(cleanup)
  with ThreadPoolExecutor(4) as pool:
   f,spare,a,b,*mirrors=pool.map(lambda s:s.enter_context(cluster()),stacks)
  root=f.d/'lab';root.mkdir()
  h.f=f;h.sites=[a,b]
  h.keys=[root/str(i) for i in range(4)]
  for d in h.keys:d.mkdir()
  pubs=[subprocess.check_output([exe/'intentlock-vault','keygen',d]).decode().strip() for d in h.keys]
  f.continuity=dict(Sites=[dict(Cluster=l.cluster,CA=node(l)['CA'],Client=client(f,i),Endpoints=l.urls) for i,l in enumerate(h.sites)],Witnesses=pubs)
  for role in ('rebuild','observer','transfer','brokerA','brokerB','identity','consent'):
   for i,l in enumerate(mirrors):shutil.copytree(l.d/('sealer' if role=='rebuild' else role),root/role/str(i))
  admins=[Ed25519PrivateKey.generate() for _ in range(3)]
  policy=root/'policy'
  pin=put(policy,dict(Primary=node(f),Spare=node(spare),Clients=[client(spare,i) for i in range(2)],Mirrors=list(map(node,mirrors)),Custodians=list(map(pub,admins))))
  for l in [f,spare,*mirrors]:l.ctl('root','put','/il15/meta/policy',pin)
  nonce=os.urandom(32).hex()
  os.environ.update(IL15_POLICY=str(policy),IL15_PIN=pin,IL15_EPOCH='0')
  try:main()
  except Exception:
   import traceback;traceback.print_exc();raise

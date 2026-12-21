# Copyright 2026 Protocol-X. Loopback-only disposable clusters and identities.
import sys,os,json,subprocess,tempfile,shutil,contextlib,time
from pathlib import Path
sys.path.insert(0,'bin/g14')
from cluster import cluster,ThreadPoolExecutor
from scenario import scenario,exe,sha,enc,digest,sign,put,check

def env(n,role=None,regional=None):
 site=n%2
 return dict(os.environ,IL14_GENERATION=str(n),INTENTLOCK_FLEET_DIR=str(f.d/(role or ('brokerB' if site else 'brokerA'))),INTENTLOCK_FLEET_ENDPOINT=f.urls[0],IL14_REGION_DIR=str(sites[site].d/(regional or 'brokerA')))
def run(t,mode,n,*args,role=None,regional=None,fail=False):
 p=subprocess.run([exe/'intentlock-handoff',mode,t.profile,t.pin,*args],capture_output=True,timeout=40,env=env(n,role,regional))
 if fail:
  if not p.returncode or p.stdout:raise ValueError('unexpected success '+mode)
 elif p.returncode:raise ValueError((mode,n,p.stderr[-180:]))
 return p.stdout
def start(count):
 os.environ.update(env(0))
 t,ref,live=scenario(Path(tempfile.mkdtemp(dir=f.d)),'ok',count,f)
 t.live=live;t.st=t.d/'status';t.ref=ref
 for s in ('','.sig'):shutil.copy(t.d/('event.approval'+s),t.st/(t.pin+'.approval'+s))
 t.parent='genesis'
 return t
def lease(t,n):
 path=t.st/(t.pin+'.lease')
 now=int(time.time())
 sign(path,dict(json.loads(path.read_bytes()),Issued=now,Expires=now+15),t.live,'lease-'+str(n))
def review(t,n,fail=False,**kw):
 r=run(t,'recheck',n,t.tip,fail=fail,**kw)
 if not fail:check(json.loads(r)==t.ref)
def freeze(t,n):
 token=os.urandom(32).hex()
 run(t,'freeze',n,token,fail=True)
 for _ in range(2):run(t,'freeze',n,token,role='transfer')
 run(t,'freeze',n,os.urandom(32).hex(),role='transfer',fail=True)
 review(t,n,True)
 return token
def proposal(t,n,token,denied=0):
 now=int(time.time())
 def h(ext):return sha((t.st/(t.pin+'.'+ext)).read_bytes())
 m=dict(Profile=t.pin,Parent=t.parent,Nonce=token,Enrollment=h('identity'),Confirmation=h('confirmation'),Approval=h('approval'),Generation=n,Slots=t.slots,Denied=denied,Issued=now,Expires=now+120)
 return signed(t,m)
def signed(t,m):
 import base64
 def signature(k,role):return base64.b64encode(k.sign(b'IntentLock/G14/'+role+b'-handoff/v1\n'+enc(m))).decode()
 return dict(Plan=m,Identity=signature(t.identity,b'identity'),Consent=signature(t.consent,b'consent'),Votes=[])
def attest(t,c,fail=False):
 path=t.d/'proposal';put(path,c)
 def vote(i):return run(t,'attest',0,path,keys[i],role='observer',fail=fail)
 if fail:vote(0);return
 with ThreadPoolExecutor(4) as pool:
  votes=list(map(json.loads,pool.map(vote,range(4))))
 return dict(c,Votes=votes)
def activate(t,c,fail=False,role='transfer'):
 n=c['Plan']['Generation']
 path=t.st/(t.pin+'.epoch-'+str(n));put(path,c)
 run(t,'activate',n,path,role=role,regional='restorer',fail=fail)
 if not fail:t.parent=digest(c['Plan'])
def relocate(t):
 # Reconstruct a separate local vault via both G13 quorum rounds. Switch mount paths only while fenced.
 import drfixture as dr
 dr.root=t.d
 dr.cust=[dr.key('admin'+str(i)) for i in range(3)]
 dr.wit=[dr.key('dr-witness'+str(i)) for i in range(4)]
 cfg=dr.directory('cfg');ar=dr.directory('archive')
 p=json.loads(t.profile.read_bytes())
 dest=[str(dr.directory('b-'+x)) for x in ('objects','ledger')]
 sites=[p['Targets'],dest,[str(dr.directory('spare-'+x)) for x in ('objects','ledger')]]
 pol=enc(dict(Vault=p['Vault'],Public=p['Public'],Genesis=t.slots[0],Mode='local-lab',Sites=sites,Custodians=[x[1] for x in dr.cust],Witnesses=[x[1] for x in dr.wit]))
 path=cfg/'policy.json';path.write_bytes(pol);path.chmod(0o400);dr.base=[cfg,sha(pol)]
 for wd,_ in dr.wit:dr.call(dr.dr,'enroll',*dr.base,wd)
 dr.call(dr.dr,'export',*dr.base,t.tip,ar,'0')
 dr.complete('audit',t.tip,ar,0)
 for name in sites[0]:Path(name).rename(name+'-offline')
 dr.complete('restore',t.tip,ar,1)
 for source,target in zip(dest,sites[0]):Path(source).rename(target)
 print('PASS two-round witnessed vault restoration to separate destination',flush=True)
@contextlib.contextmanager
def unavailable(lab):
 import signal
 try:
  for p in lab.nodes:p.send_signal(signal.SIGSTOP)
  yield
 finally:
  for p in lab.nodes:p.send_signal(signal.SIGCONT)
  lab.wait()
def mid(t):
 t.st=t.d/'status';t.parent='genesis'
 for suffix in ('','.sig'):shutil.copy(t.d/('event.approval'+suffix),t.st/(t.pin+'.approval'+suffix))
 tok=freeze(t,0)
 c=attest(t,proposal(t,1,tok));activate(t,c)
 os.environ.update(env(1))
def main():
 t=start(2)
 review(t,0)
 review(t,0,True,role='brokerB')
 print('PASS initial site and wrong-client rejection',flush=True)
 x=freeze(t,0)
 req=proposal(t,1,x)
 for bad in [dict(req,Identity=req['Consent']),signed(t,dict(req['Plan'],Slots=t.slots[:-1])),signed(t,dict(req['Plan'],Nonce='e'*64))]:attest(t,bad,True)
 c=attest(t,req)
 activate(t,dict(c,Votes=c['Votes'][:2]),True)
 activate(t,dict(c,Votes=[c['Votes'][0]]*3),True)
 activate(t,c,True,role='brokerA')
 run(t,"activate",0,t.st/(t.pin+".epoch-1"),role="transfer",regional="restorer",fail=True)
 relocate(t)
 with unavailable(sites[0]):
  activate(t,c);activate(t,c)
  lease(t,1);review(t,1)
 lease(t,0)
 review(t,1,True)
 lease(t,1);review(t,1)
 lease(t,0);review(t,0,True)
 print('PASS A to B, nonce, stale slots, quorum, RBAC, idempotency and stale lease',flush=True)
 y=freeze(t,1)
 c2=attest(t,proposal(t,2,y))
 activate(t,c2)
 lease(t,2);review(t,2)
 for n in (0,1):
  lease(t,n);review(t,n,True)
 activate(t,c,True)
 print('PASS B to A, stale generations and replayed activation',flush=True)
 with unavailable(f):
  lease(t,2);review(t,2,True)
 lease(t,2);review(t,2)
 print('PASS quorum loss withheld review and reconnection restored the current generation',flush=True)
 # Withdraw between signing and activation. Old certificate must fail.
 tok=freeze(t,2)
 req=proposal(t,3,tok);c3=attest(t,req)
 activate(t,c3,True,role='brokerA')
 run(t,'revoke',2,role='consent')
 activate(t,c3,True)
 c4=attest(t,proposal(t,3,tok,2));activate(t,c4)
 lease(t,3);review(t,3,True)
 k='/il14/consent/'+t.pin
 check(sites[1].ctl('restorer','get',k,'--print-value-only').strip()==b'stopped')
 tok=freeze(t,3)
 run(t,'revoke-identity',3,role='identity')
 attest(t,proposal(t,4,tok,0),True)
 activate(t,attest(t,proposal(t,4,tok,3)))
 lease(t,4);review(t,4,True)
 p=json.loads(t.profile.read_bytes())
 ik='/il14/identity/'+digest([p['Tenant'],p['Scope']['Principal'],p['Route']['User']])
 for name in (k,ik):check(sites[0].ctl('restorer','get',name,'--print-value-only').strip()==b'stopped')
 print('PASS withdrawal race, denial recovery, sticky identity and consent stops on failback',flush=True)
 f.mid=mid
 t=start(3)
 review(t,1)
 p=json.loads(t.profile.read_bytes())
 first='/il14/slot/'+digest([p['Tenant'],p['Stream']])+'/0'
 sites[1].ctl('restorer','put',first,'tampered')
 review(t,1,True)
 print('PASS post-recovery historical slot overwrite blocked',flush=True)
 print('PASS in-flight workflow resumed in another session after mid-sequence transfer',flush=True)
if __name__=='__main__':
 with contextlib.ExitStack() as stack:
  f=stack.enter_context(cluster())
  sites=[stack.enter_context(cluster()) for i in range(2)]
  keys=[Path(tempfile.mkdtemp(dir=f.d)) for i in range(4)]
  pubs=[subprocess.check_output([exe/'intentlock-vault','keygen',d]).decode().strip() for d in keys]
  f.continuity=dict(Sites=[dict(Cluster=l.cluster,CA=sha((l.d/'brokerA/ca.pem').read_bytes()),Client=sha((f.d/('brokerB' if i else 'brokerA')/'cert.pem').read_bytes()),Endpoints=l.urls) for i,l in enumerate(sites)],Witnesses=pubs)
  main()

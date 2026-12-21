# Copyright 2026 Protocol-X. Disposable mTLS clusters only.
from lab import measure,platform
import sys,os,contextlib,subprocess,time,json,shutil,base64
from pathlib import Path
sys.path.insert(0,'bin/g18')
release=Path(os.environ.get('IL_TEST_BIN','bin/g18')).resolve()
os.environ['IL_TEST_BIN']=str(Path('bin/g18/lab').resolve())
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
 r['IL18_MIRRORS']=str(root/(role or ('brokerB' if n%2 else 'brokerA')))
 return r
h.env=env
def permit(state,seconds=0):
 now=int(time.time())+seconds
 m=dict(Policy=pin,Nonce=nonce,State=state,Issued=now,Expires=now+120)
 def vote(k):return dict(Key=pub(k),Signature=base64.b64encode(k.sign(b'IntentLock/G18/global/v1\n'+enc(m))).decode())
 return dict(Plan=m,Votes=list(map(vote,admins[:2])))
def call(v,fail=False,role='rebuild'):
 seal=v['Plan']['State']=='seal'
 path=root/('seal' if seal else 'permit')
 put(path,v)
 r=subprocess.run([exe/'intentlock-confidential','seal-global' if seal else 'restore-global',pin,path],env=dict(os.environ,IL18_MIRRORS=str(root/role),INTENTLOCK_FLEET_DIR=str(spare.d/role)),capture_output=True,timeout=45)
 if fail:check(r.returncode!=0 and not r.stdout);return
 if r.returncode:raise RuntimeError(r.stderr)
 return r.stdout.strip().decode()
def read(l):
 raw=json.loads(l.ctl('root','-w','json','get','/il18/','--prefix'))
 return {k:base64.b64decode(v['value']).decode() for v in raw['kvs'] if not (k:=base64.b64decode(v['key']).decode()).startswith(('/il18/cluster','/il18/meta/'))}
import tempfile,shlex
from cryptography.hazmat.primitives.serialization import PrivateFormat,NoEncryption
def seed(k):return k.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption())
def relay(path,dev):
 cmd=['/usr/bin/bwrap','--unshare-all','--die-with-parent','--new-session','--cap-drop','ALL','--clearenv','--setenv','GOMAXPROCS','2','--ro-bind',str(exe/'intentlock-confidential'),'/signer','--ro-bind',str(secrets[dev]),'/keys','--bind',str(devices[dev]),'/state','--dev','/dev','/signer','guest','/state']
 path.write_text('#!/bin/sh\nexec '+shlex.join(cmd)+'\n');path.chmod(0o700)
def service(i,role,v=None,fail=False):
 if role=='identity-key':
  return subprocess.check_output(['/usr/bin/bwrap','--unshare-all','--die-with-parent','--cap-drop','ALL','--ro-bind',str(exe/'intentlock-confidential'),'/signer','--ro-bind',str(secrets[i]),'/keys','--bind',str(devices[i]),'/state','--dev','/dev','/signer','witness','/state','sim',role]).decode().strip()
 base=root/('private-'+role)
 base.mkdir(exist_ok=True);(base/'caller.seed').write_bytes(seed(callers[role]));relay(base/'0',i)
 r=subprocess.run([exe/'intentlock-confidential','private','0',keys[i]],env=dict(os.environ,IL18_MIRRORS=str(base)),input=enc(v) if v else b'',capture_output=True,timeout=15)
 if fail:check(r.returncode!=0 and not r.stdout);return
 if r.returncode:raise RuntimeError((i,role,r.stderr))
 if r.stdout:return json.loads(r.stdout)
def connect(i,dev):
 for role in ('brokerA','brokerB','transfer','observer','identity','consent','rebuild'):
  d=root/role;d.mkdir(exist_ok=True)
  k=callers[dict(brokerA='broker',brokerB='broker',rebuild='seal').get(role,role)]
  (d/'caller.seed').write_bytes(seed(k));relay(d/str(i),dev)
def rotate(i,j,t):
 history=json.loads(roster.read_bytes())
 data=service(current[(i+1)%4],'inspect')
 parent=digest(dict(history[-1]['Plan'],Issued=0,Expires=0)) if history else pin
 now=int(time.time())
 def plan(key):
  p=dict(Root=pin,Parent=parent,State=digest(data),Key=key,Index=i,Issued=now,Expires=now+300)
  def vote(k):return dict(Key=pub(k),Signature=base64.b64encode(k.sign(b'IntentLock/G18/replace/v1\n'+enc(p))).decode())
  return dict(Plan=p,Candidate=None,Approvals=list(map(vote,admins[:2])),Locks=[],Join=None)
 v=plan(keys[j]);m=dict(History=history,Next=v,Data=data)
 keep=[dev for idx,dev in enumerate(current) if idx!=i]
 service(keep[0],'lock',m,True)
 v['Candidate']=service(j,'candidate',m)
 service(keep[0],'lock',dict(m,Next=plan(keys[0])),True)
 service(keep[0],'lock',dict(m,Next=dict(v,Approvals=v['Approvals'][:1])),True)
 service(keep[0],'lock',dict(m,Data={}),True)
 service(j,'join',m,True)
 for dev in keep:v['Locks'].append(service(dev,'lock',m))
 service(j,'join',dict(m,Next=dict(v,Locks=[v['Locks'][0]]*3)),True)
 h.lease(t,1);h.review(t,1,True)
 service(keep[0],'commit',m,True)
 v['Join']=service(j,'join',m)
 check(service(j,'inspect')==data)
 for dev in keep:
  service(dev,'commit',m);service(dev,'commit',m)
 connect(i,j);current[i]=j
 h.lease(t,1);h.review(t,1,True)
 put(roster,history+[v])
 h.lease(t,1);h.review(t,1)
 say('rotation '+str(len(history)+1)+' preserved state, blocked stale roster, duplicate locks, unauthorized join and key reuse')
def exercise(t):
 # Capture the relay byte stream and replay an old TLS transcript on fresh sessions.
 for i in (0,1):
  client=root/'brokerB'/str(i)
  client.write_text(client.read_text().replace('exec ','').rstrip()+' | tee '+str(root/('capture'+str(i)))+'\n')
 h.lease(t,1);h.review(t,1)
 for i in (0,1):
  captured=(root/('capture'+str(i))).read_bytes()
  check(len(captured)>1200 and pin.encode() not in captured and b'Signature' not in captured)
  client=root/'brokerB'/str(i)
  client.write_text('#!/bin/sh\ncat '+str(root/('capture'+str(i)))+'\n')
 h.lease(t,1);h.review(t,1,True)
 for i in (0,1):connect(i,i)
 h.lease(t,1);h.review(t,1)
 say('two replayed TLS streams rejected, no plaintext witness result in capture')
def main():
 global nonce
 t=h.start(2);h.review(t,0)
 tok=h.freeze(t,0);v=h.attest(t,h.proposal(t,1,tok));h.activate(t,v)
 h.lease(t,1);h.review(t,1)
 say('signed witness decisions across regional failover')
 exercise(t)
 u=h.start(2)
 old={k.name:k.read_bytes() for k in devices[0].iterdir() if len(k.name)==64}
 check(old and all(pin.encode() not in record and b'/il18/' not in record for record in old.values()))
 for source in devices[0].iterdir():
  if source.name not in old:continue
  source.write_bytes(bytes([old[source.name][0]^1])+old[source.name][1:])
 service(0,'inspect',fail=True)
 for name,value in old.items():(devices[0]/name).write_bytes(value)
 secret=secrets[0]/'storage.key';saved=secret.read_bytes();secret.write_bytes(os.urandom(32))
 service(0,'inspect',fail=True);secret.write_bytes(saved)
 check(service(0,'inspect'))
 say('ciphertext-only storage and rejection under substituted storage key')
 h.run(u,'revoke',0,role='consent')
 s=service(0,'inspect')
 k='/il18/consent/'+u.pin
 check(s[k]=='stopped')
 condition=f'version("/il18/meta/policy") = "1"\nvalue("/il18/meta/policy") = "{pin}"\n'
 def request(op,key):
  body=condition+f'version("{key}") = "0"\n\n{op}\n\nget {key}\n\n'
  return dict(Root=pin,Roster=pin,Nonce=nonce,Body=body,Index=0,Scan=False)
 service(0,'consent',request('put '+k+' stopped',k),True)
 service(0,'consent',request('del '+k,k),True)
 other='/il18/identity/'+u.pin
 service(0,'broker',request('put '+other+' stopped',other),True)
 check(service(0,'inspect')==s)
 say('independent service refused overwrite, deletion and unauthorized writes')
 for k in devices[0].iterdir():
  if len(k.name)==64 and k.name not in old:k.unlink()
 service(0,'inspect',fail=True);service(0,'init',fail=True)
 h.lease(t,1);h.review(t,1)
 h.lease(u,0);h.review(u,0,True)
 say('NV head rejected disk rollback and reinitialization, three remaining witnesses still available')
 rotate(0,4,t)
 rotate(1,5,t)
 h.lease(u,0);h.review(u,0,True)
 with h.unavailable(f):
  state=call(permit('seal'));v=permit(state);check(call(v)==state)
  h.f=spare;os.environ.update(IL18_EPOCH='1',IL18_CERT=str(root/'permit'))
  h.lease(t,1);h.review(t,1)
  h.lease(u,0);h.review(u,0,True)
 say('global recovery after two membership transitions preserved regional generation and withdrawal')
 h.f=f;os.environ['IL18_EPOCH']='0';h.lease(t,1);h.review(t,1,True)
 say('revived primary fenced')
 h.f=spare;os.environ['IL18_EPOCH']='1'
 for j,fault in enumerate(['ima','boot','kernel']):
  dev=current[j]
  shutil.copy(secrets[dev]/'auth',devices[dev]/'auth')
  evidence=subprocess.check_output(['bin/g18/simulator',devices[dev],fault],timeout=8)
  (devices[dev]/'auth').unlink()
  check(b'policy' in evidence.lower())
  service(dev,'inspect',fail=True)
  h.lease(t,1);h.review(t,1,j>=1)
  say(fault+' measurement drift blocked TPM signing with valid password, live quorum enforced')
def stop(p):p.terminate();p.wait(5)
with contextlib.ExitStack() as stack:
 root=Path(stack.enter_context(tempfile.TemporaryDirectory()))
 devices=[root/('w'+str(i)) for i in range(6)]
 secrets=[Path(stack.enter_context(tempfile.TemporaryDirectory(dir='/dev/shm'))) for _ in devices]
 current=list(range(4));keys=[]
 for i,d in enumerate(devices):
  d.mkdir();(d/'auth').write_bytes(os.urandom(64))
  (d/'ak.auth').write_bytes(os.urandom(32));measure(d,exe)
  p=subprocess.Popen(['bin/g18/simulator',d],stdout=subprocess.PIPE)
  stack.callback(stop,p);check(p.stdout.readline()==b'ready\n')
  for name in ('auth','ak.auth'):shutil.move(d/name,secrets[i]/name)
  (secrets[i]/'storage.key').write_bytes(os.urandom(32))
  keys.append(service(i,'identity-key'))
 check(len(set(keys))==6)
 stacks=[contextlib.ExitStack() for _ in range(4)]
 def cleanup():
  with ThreadPoolExecutor(4) as pool:list(pool.map(lambda s:s.close(),stacks))
 stack.callback(cleanup)
 with ThreadPoolExecutor(4) as pool:f,spare,a,b=pool.map(lambda s:s.enter_context(cluster()),stacks)
 h.f=f;h.sites=[a,b];h.keys=[root/('key'+str(i)) for i in range(4)]
 for d in h.keys:d.mkdir()
 pubs=[subprocess.check_output([exe/'intentlock-vault','keygen',d]).decode().strip() for d in h.keys]
 f.continuity=dict(Sites=[dict(Cluster=l.cluster,CA=node(l)['CA'],Client=client(f,i),Endpoints=l.urls) for i,l in enumerate(h.sites)],Witnesses=pubs)
 admins=[Ed25519PrivateKey.generate() for _ in range(3)]
 policy=root/'policy';roster=root/'roster';put(roster,[])
 mirrors=[dict(Cluster=i+1,CA=sha(keys[i].encode()),Endpoints=[]) for i in range(4)]
 callers={r:Ed25519PrivateKey.generate() for r in ('broker','observer','transfer','identity','consent','seal','inspect','candidate','lock','join','commit','init')}
 shield=root/'shield'
 def guest(i,k):return dict(Witness=k,Product='Milan',Chip=('%02x'%(i+1))*64,Instance=sha(k.encode()),Launch='01'*48,IDKey='03'*48,VCEK=sha(('v'+k).encode()),MinSVN=1,MinTCB=0x0101000000000101,MinBuild=1,MinVersion=256)
 ident=put(shield,dict(Guests=[guest(i,k) for i,k in enumerate(keys)],Roles={r:pub(k) for r,k in sorted(callers.items())}))
 os.environ.update(IL18_SHIELD=str(shield))
 pin=put(policy,dict(Shield=ident,Platforms=[platform(d,k,exe) for d,k in zip(devices,keys)],Primary=node(f),Spare=node(spare),Clients=[client(spare,i) for i in range(2)],Mirrors=mirrors,Custodians=list(map(pub,admins)),Hardware=keys[:4]))
 for l in [f,spare]:l.ctl('root','put','/il18/meta/policy',pin)
 nonce=os.urandom(32).hex()
 os.environ.update(IL18_POLICY=str(policy),IL18_PIN=pin,IL18_ROSTER=str(roster),IL18_EPOCH='0')
 for d in secrets:shutil.copy(policy,d/'policy');shutil.copy(shield,d/'shield')
 for i in current:service(i,'init');connect(i,i)
 say('six independent simulated TPMs and signed synthetic SNP evidence, four NV anchored enrolments')
 check(service(3,'inspect'));env0=dict(os.environ,IL18_MIRRORS=str(root/'private-inspect'))
 r=subprocess.run([release/'intentlock-confidential','private','0',keys[3]],input=b'',env=env0,capture_output=True,timeout=15)
 check(r.returncode!=0 and not r.stdout)
 say('release build refused simulated guest on matching inspection request')
 r=subprocess.run([release/'intentlock-confidential','guest',devices[0]],input=b'',capture_output=True,timeout=5)
 check(r.returncode!=0 and not r.stdout)
 say('release guest refuses unprovisioned startup')
 try:main()
 except Exception:
  import traceback;traceback.print_exc();raise

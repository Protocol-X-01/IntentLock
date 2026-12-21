# Copyright 2026 Protocol-X. Supplemental extracted-package contention test.
from lab import measure,platform
import contextlib,concurrent.futures,os,json,hashlib,tempfile,tarfile,subprocess
from pathlib import Path
os.umask(0o077)
def check(value):
 if not value:raise RuntimeError("witness invariant")
def enc(v):return json.dumps(v,separators=(',',':')).encode()
def digest(v):return hashlib.sha256(v).hexdigest()
def call(i,role,v=None):
 return subprocess.run([exe/'isolated.sh',exe/'intentlock-attested',devices[i],'sim',role],input=enc(v) if v else b'',capture_output=True,timeout=15)
def node(i):return dict(Cluster=10+i,CA=digest(bytes([i])),Endpoints=['https://local%d.invalid:%d'%(i,j) for j in range(1,4)])
with tempfile.TemporaryDirectory() as tmp,contextlib.ExitStack() as stack:
 root=Path(tmp);exe=root/'intentlock-attested-g17-study1-linux-amd64'
 with tarfile.open('dist/'+exe.name+'.tar.gz') as t:t.extractall(root,filter='data')
 subprocess.run(['sha256sum','--quiet','-c','SHA256SUMS'],cwd=exe,check=True)
 devices=[root/str(i) for i in range(4)];keys=[]
 def stop(p):p.terminate();p.wait(5)
 for i,d in enumerate(devices):
  d.mkdir();(d/'auth').write_bytes(os.urandom(64))
  (d/'ak.auth').write_bytes(os.urandom(32));measure(d,exe)
  p=subprocess.Popen(['bin/g17/simulator',d],stdout=subprocess.PIPE);stack.callback(stop,p)
  check(p.stdout.readline()==b'ready\n')
  key=call(i,'identity-key');check(key.returncode==0);keys.append(key.stdout.strip().decode())
 mirrors=[dict(Cluster=i+1,CA=digest(k.encode()),Endpoints=[]) for i,k in enumerate(keys)]
 config=enc(dict(Platforms=[platform(d,k,exe) for d,k in zip(devices,keys)],Primary=node(0),Spare=node(1),Clients=[digest(os.urandom(32)) for _ in range(2)],Mirrors=mirrors,Custodians=[digest(os.urandom(32)) for _ in range(3)],Hardware=keys))
 pin=digest(config)
 for i,d in enumerate(devices):
  (d/'policy').write_bytes(config);check(call(i,'init').returncode==0)
 k='/il17/slot/'+pin+'/0'
 def race(n):
  tip='1:'+digest(bytes([n]))
  body=f'version("/il17/meta/policy") = "1"\nvalue("/il17/meta/policy") = "{pin}"\nversion("{k}") = "0"\n\nput {k} {tip}\n\nget {k}\n\n'
  r=call(0,'broker',dict(Root=pin,Roster=pin,Nonce=os.urandom(32).hex(),Body=body,Index=0,Scan=False))
  if r.returncode:check(not r.stdout);return None
  check(json.loads(r.stdout)['Signature']);return tip
 with concurrent.futures.ThreadPoolExecutor(8) as pool:winners=[v for v in pool.map(race,range(32)) if v]
 check(len(winners)==1 and json.loads(call(0,'inspect').stdout)[k]==winners[0])
 print('PASS 32 contenders, one successful signature and one matching immutable value')
 # Re-enrolment must fail both before and after record corruption.
 check(call(0,'init').returncode!=0)
 for f in devices[0].iterdir():
  if len(f.name)==64:f.write_bytes(b'{}')
 check(call(0,'inspect').returncode!=0 and call(0,'init').returncode!=0)
 print('PASS corrupted record and second enrolment rejected')

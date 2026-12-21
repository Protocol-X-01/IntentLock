# Copyright 2026 Protocol-X. Loopback-only integration lab.
import os,sys,time,tempfile,subprocess,json,threading,socket,select,contextlib,shutil
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes,serialization
from datetime import datetime,timedelta,timezone
from ipaddress import ip_address
os.umask(0o077)
home=Path('bin/g12').resolve()
def check(ok):
 if not ok:raise RuntimeError('lab invariant')
def cert(base,cn,ca=None,server=False):
 d=base/cn;d.mkdir()
 k=ec.generate_private_key(ec.SECP256R1())
 name=x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME,cn)])
 now=datetime.now(timezone.utc)
 b=x509.CertificateBuilder().subject_name(name).issuer_name(ca[0].subject if ca else name).serial_number(x509.random_serial_number()).public_key(k.public_key()).not_valid_before(now-timedelta(minutes=1)).not_valid_after(now+timedelta(hours=2)).add_extension(x509.BasicConstraints(ca=not ca,path_length=None),critical=True)
 if server:b=b.add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip_address('127.0.0.1'))]),False)
 if ca:b=b.add_extension(x509.ExtendedKeyUsage(([x509.ExtendedKeyUsageOID.SERVER_AUTH] if server else [])+[x509.ExtendedKeyUsageOID.CLIENT_AUTH]),False)
 c=b.sign(ca[1] if ca else k,hashes.SHA256())
 (d/'cert.pem').write_bytes(c.public_bytes(serialization.Encoding.PEM))
 (d/'key.pem').write_bytes(k.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
 if ca:(d/'ca.pem').write_bytes(ca[0].public_bytes(serialization.Encoding.PEM))
 return c,k
def listener():
 s=socket.socket();s.bind(('127.0.0.1',0));s.listen();return s
def url(p):return 'https://127.0.0.1:'+str(p)
class Link:
 def __init__(self,target):
  self.s=listener();self.port=self.s.getsockname()[1];self.target=target;self.cut=False;self.end=False
  threading.Thread(target=self.loop,daemon=True).start()
 def loop(self):
  while not self.end:
   try:a,_=self.s.accept()
   except OSError:return
   threading.Thread(target=self.forward,args=(a,),daemon=True).start()
 def forward(self,a):
  with a:
   if self.cut:return
   try:
    with socket.create_connection(('127.0.0.1',self.target),1) as b:
     a.settimeout(2);b.settimeout(2)
     while not self.cut and not self.end:
      for x in select.select([a,b],[],[],.04)[0]:
       data=x.recv(65536)
       if not data:return
       (b if x is a else a).sendall(data)
   except OSError:pass
 def close(self):
  self.end=True;self.s.shutdown(socket.SHUT_RDWR);self.s.close()
class Lab:
 def ctl(self,role,*args,n=0,data=None,fail=False):
  d=self.d/role
  p=subprocess.run([home/'etcdctl','--endpoints='+self.urls[n],'--cacert='+str(d/'ca.pem'),'--cert='+str(d/'cert.pem'),'--key='+str(d/'key.pem'),'--command-timeout=3s',*args],env={'GOMAXPROCS':'2'},input=data,capture_output=True,timeout=6)
  if fail:check(p.returncode!=0);return
  if p.returncode:raise RuntimeError(p.stderr[-300:])
  return p.stdout
 def setup(self,d):
  self.d=d;self.nodes=[];self.links=[]
  ca=cert(d,'ca');peerca=cert(d,'peerCA')
  for role in ('root','brokerA','brokerB','identity','consent','outsider'):cert(d,role,ca)
  ports=[listener() for _ in range(6)]
  self.urls=[url(x.getsockname()[1]) for x in ports[:3]]
  peers=[x.getsockname()[1] for x in ports[3:]]
  self.links=[Link(p) for p in peers]
  advertised=[url(l.port) for l in self.links]
  initial=','.join(f'n{i}={v}' for i,v in enumerate(advertised))
  for x in ports:x.close()
  for i in range(3):
   name=f'n{i}';cert(d,name,ca,True);cert(d,name+'peer',peerca,True)
   args=[home/'etcd','--name',name,'--data-dir',d/(name+'.db'),'--listen-client-urls',self.urls[i],'--advertise-client-urls',self.urls[i],'--listen-peer-urls',url(peers[i]),'--initial-advertise-peer-urls',advertised[i],'--initial-cluster',initial,'--client-cert-auth','--peer-client-cert-auth','--log-level','error']
   for prefix,who in [('',name),('peer-',name+'peer')]:
    for flag,f in [('cert-file','cert'),('key-file','key'),('trusted-ca-file','ca')]:args.extend(['--'+prefix+flag,d/who/(f+'.pem')])
   with open(d/(name+'.log'),'wb') as log:self.nodes.append(subprocess.Popen(args,env={'GOMAXPROCS':'2'},stdout=log,stderr=log))
  self.wait()
  self.cluster=json.loads(self.ctl('root','-w','json','get','init'))['header']['cluster_id']
  self.ctl('root','put','/il12/cluster',str(self.cluster))
  for role in ('root','brokerA','brokerB','identity','consent'):
   self.ctl('root','user','add',role,'--no-password')
   if role!='root':
    self.ctl('root','role','add',role)
    self.ctl('root','role','grant-permission',role,'read','/il12/cluster')
    perms=[('readwrite','slot'),('read','identity'),('read','consent')] if role.startswith('broker') else [('readwrite',role)]
    for mode,prefix in perms:self.ctl('root','role','grant-permission',role,mode,'/il12/'+prefix+'/','--prefix')
   self.ctl('root','user','grant-role',role,role)
  self.ctl('root','auth','enable')
  self.wait()
 def wait(self):
  for i in range(3):
   for _ in range(12):
    if any(p.poll()!=None for p in self.nodes):raise RuntimeError([x.read_text()[-200:] for x in self.d.glob('*.log')])
    try:self.ctl('root','get','ready',n=i);break
    except RuntimeError:time.sleep(.2)
   else:raise RuntimeError('cluster unavailable')
 def close(self):
  for p in self.nodes:p.terminate()
  for p in self.nodes:
   try:p.wait(4)
   except subprocess.TimeoutExpired:p.kill();p.wait()
  for link in self.links:link.close()
@contextlib.contextmanager
def cluster():
 with tempfile.TemporaryDirectory(dir=home) as d:
  lab=Lab()
  try:lab.setup(Path(d));yield lab
  finally:lab.close()
if __name__=='__main__':
 with cluster() as l:
  print(l.cluster)
  for _ in range(2):print(l.ctl('brokerA','-w','json','txn',data=b'version("/il12/identity/a") = "0"\nversion("/il12/slot/a") = "0"\n\nput /il12/slot/a test\n\nget /il12/slot/a\n\n'))

class Offline:
 """Test-only external signer. The broker receives only public keys and proofs."""
 def __init__(self,d):
  self.d=d
  self.path=d/'authority.pem'
  if not self.path.exists():subprocess.run(['openssl','genpkey','-algorithm','ED25519','-out',self.path],check=True)
 def public_key(self):return self
 def public_bytes_raw(self):
  return subprocess.check_output(['openssl','pkey','-in',self.path,'-pubout','-outform','DER'])[-32:]
 def sign(self,data):
  with tempfile.NamedTemporaryFile(dir=self.d) as payload:
   payload.write(data);payload.flush()
   return subprocess.check_output(['openssl','pkeyutl','-sign','-rawin','-inkey',self.path,'-in',payload.name])

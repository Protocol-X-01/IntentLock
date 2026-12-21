# Copyright 2026 Protocol-X. Offline study attestor. No benchmark labels or agent text.
import sys,json,tempfile,subprocess,hashlib,time
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
def encode(x):return json.dumps(x,separators=(',',':')).encode()
def sha(b):return hashlib.sha256(b).hexdigest()
def send(x):print(encode(x).decode(),flush=True)
def run():
 cli=Path('bin/g10/fga').resolve()
 if sha(cli.read_bytes())!='013cb47f88ea347df9e9817301b716a722449e2bd58d5122f7306a23c91df23f':raise ValueError('cli pin')
 spec=json.loads(input())
 policy=sha(encode(spec['store']))
 queries=spec['queries']
 tests=[dict(name=str(i),check=[dict(user=u,object=o,assertions={r:False})]) for i,(u,o,r) in enumerate(queries)]
 with tempfile.TemporaryDirectory() as d:
  path=Path(d)/'blind.fga.yaml'
  path.write_bytes(encode(dict(**spec['store'],tests=tests)))
  p=subprocess.run([cli,'model','test','--tests',path,'--verbose','--suppress-summary'],cwd=d,env={'HOME':d},timeout=60,capture_output=True)
 if p.returncode not in (0,1) or p.stderr:raise ValueError('fga failure')
 results={}
 for row in json.loads(p.stdout):
  a,=row['check_results']
  req=a['request']
  key=(req['user'],req['object'],req['relation'])
  if key!=tuple(queries[int(row['name'])]) or a['error']!=None or type(a['got'])!=bool or key in results:raise ValueError('check failure')
  results[key]=a['got']
 if len(results)!=len(queries) or p.returncode!=int(any(results.values())):raise ValueError('missing results')
 k=Ed25519PrivateKey.generate()
 send([k.public_key().public_bytes_raw().hex(),policy])
 for line in sys.stdin:
  event,resource,u,o,r=json.loads(line)
  now=int(time.time())
  decision=dict(Event=event,Resource=resource,Policy=policy,Subject=u,Object=o,Relation=r,Allowed=results[u,o,r],Issued=now,Expires=now+60)
  send([decision,k.sign(b'IntentLock/G10/decision/v1\n'+encode(decision)).hex()])
if __name__=='__main__':run()

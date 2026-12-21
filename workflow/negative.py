# Copyright 2026 Protocol-X. Fault injection only, deliberately using a test signing key.
from run import *
def exercise():
 k=Ed25519PrivateKey.generate()
 user,obj='user:alice','doc:proposal'
 policy=sha(b'test only')
 def issue(request):
  event,resource,u,o,r=request
  now=int(time.time())
  v=dict(Event=event,Resource=resource,Policy=policy,Subject=u,Object=o,Relation=r,Allowed=True,Issued=now,Expires=now+90)
  v.update(override)
  return v,k.sign(b'IntentLock/G10/decision/v1\n'+enc(v)).hex()
 verifier=(pub(k),policy,issue)
 for override in [dict(Allowed=False),dict(Subject='user:bob'),dict(Relation='update'),dict(Object='doc:other'),dict(Event='f'*64),dict(Resource='a'*64),dict(Policy='c'*64),dict(Expires=int(time.time())+500),dict(Issued=int(time.time())-100,Expires=int(time.time())-1)]:
  result=replay(verifier,(user,obj,'edit'))
  check(not result['moved'] and result['trial']=='unverified')
 override={}
 for rel in ops:
  result=replay(verifier,(user,obj,rel))
  check(result['moved'])
 print('PASS 9 correctly signed inconsistent or negative decisions and',len(ops),'sandbox relation controls with synthetic grants')
exercise()

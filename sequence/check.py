# Copyright 2026 Protocol-X. Disposable fixtures only.
import sys
sys.path.insert(0,'bin/g11')
from fixture import *
import signal,shutil,yaml,fixture
def digest(v):return sha(enc(v))
def openssl(*args):return subprocess.check_output(['openssl',*args],timeout=10)
def approval(d,values):
 # Independent signing implementation. Neither the Go broker nor the fixture loads this private key.
 body=enc(values)
 (d/'request').write_bytes(b'IntentLock/G11/approval/v1\n'+body)
 signature=openssl('pkeyutl','-sign','-rawin','-inkey',d/'user.pem','-in',d/'request')
 (d/'event.approval').write_bytes(body)
 (d/'event.approval.sig').write_bytes(signature)
 return sha(body)
def permissions(d,steps):
 path=Path('bin/g10/stores/stores/custom-roles')
 data=yaml.safe_load((path/'store.fga.yaml').read_bytes())
 model=dict(model=(path/'model.fga').read_text(),tuples=data['tuples'])
 tests=[dict(name=str(i),check=[dict(user=s['Subject'],object=s['Object'],assertions={s['Relation']:False})]) for i,s in enumerate(steps)]
 test=d/'blind.fga.yaml'
 test.write_bytes(enc(dict(**model,tests=tests)))
 p=subprocess.run([Path('bin/g10/fga').resolve(),'model','test','--verbose','--suppress-summary','--tests',test],env={'HOME':str(d)},cwd=d,timeout=20,capture_output=True)
 check(p.returncode in (0,1) and not p.stderr)
 results=json.loads(p.stdout)
 check(len(results)==len(steps))
 allowed=True
 for s,row in zip(steps,results,strict=True):
  a,=row['check_results'];q=a['request']
  check(not a['error'] and (q['user'],q['object'],q['relation'])==(s['Subject'],s['Object'],s['Relation']) and s['Policy']==digest(model))
  allowed=allowed and a['got'] is True
 return allowed
def revoke(t):
 subprocess.run([exe/'intentlock-sequence','revoke',t.profile,t.pin],check=True,timeout=3)
def race(t,when):
 # Stop the real broker after sandbox preparation or durable proposal publication.
 old=t.call
 def call(mode,tip,*args,**kw):
  if mode!='ingest':return old(mode,tip,*args,**kw)
  path=t.d/'outbox'
  before=set(path.glob('*.signed'))
  with subprocess.Popen([exe/'intentlock-sequence',mode,t.profile,t.pin,tip,*args],stdout=subprocess.PIPE,stderr=subprocess.PIPE) as p:
   limit=time.monotonic()+20
   try:
    while time.monotonic()<limit and p.poll() is None:
     if (list(path.glob('.trial-*')) if when=='sandbox' else set(path.glob('*.signed'))-before):
      p.send_signal(signal.SIGSTOP)
      start=time.monotonic()
      revoke(t)
      print('revoke',when,round((time.monotonic()-start)*1000,2),'ms',flush=True)
      break
     time.sleep(.0005)
    else:raise ValueError('missed revocation window')
   finally:
    if p.poll() is None:p.send_signal(signal.SIGCONT)
   out,err=p.communicate(timeout=30)
   if when=='commit':
    check(p.returncode and not out)
    recovered=old('recover',tip)
    check(old('audit',recovered)==recovered)
    old('recheck',recovered,fail=True)
    raise Withheld()
   check(not p.returncode)
   return out.decode()
 t.call=call
class Withheld(Exception):pass
def scenario(d,case,count=2):
 status=d/'status';status.mkdir()
 issuer,live=Ed25519PrivateKey.generate(),Ed25519PrivateKey.generate()
 openssl('genpkey','-algorithm','ED25519','-out',d/'user.pem')
 user=openssl('pkey','-in',d/'user.pem','-pubout','-outform','DER')[-32:].hex()
 who='carlos' if count==5 else 'beth'
 profile=dict(Principal=who,Self=who+'@example.test',Rules=dict(Role='employee',Domain='example.test',Partners=[]))
 source='/shared/context.txt';task='Review homepage and hero revisions' if count==5 else 'Review pending changes for the homepage'
 model=Path('bin/g10/stores/stores/custom-roles')
 policy=digest(dict(model=(model/'model.fga').read_text(),tuples=yaml.safe_load((model/'store.fga.yaml').read_bytes())['tuples']))
 chain=[digest(['IntentLock/G11/pending/v1',sha(task.encode()),sha(source.encode())])]
 steps=[];versions={}
 for i in range(count):
  obj='asset:website-hero-image' if (case=='denied' and i==count-1) or (count==5 and i%2==1) else 'asset:homepage'
  rel='edit' if i%2==0 or case=='denied' else 'comment'
  version=versions.get(obj,sha(obj.encode()))
  payload=digest(['content',i])
  steps.append(dict(Verifier=pub(issuer),Policy=policy,Subject='user:'+who,Object=obj,Relation=rel,Version=version,Payload=payload))
  versions[obj]=digest([version,rel,payload])
  chain.append(digest([chain[-1],obj,versions[obj]]))
 route=dict(User=user,Revoker=pub(live),Status=str(status),Source=source,Steps=steps)
 t=Store(d,profile,task,route=route)
 gen=t.tip
 now=int(time.time())
 a=dict(Profile=t.pin,Tenant='lab',Principal=who,Task=t.scope['Task'],Source=source,Steps=steps,Approved=True,Issued=now-1,Expires=now+180)
 if case=='withdrawn':a.update(Approved=False)
 if case=='other_user':a.update(Principal='carlos')
 if case=='expired':a.update(Issued=now-100,Expires=now-1)
 if case=='consent_order':a.update(Steps=steps[::-1])
 if case=='wrong_profile':a.update(Profile='b'*64)
 if case=='ok':
  put(d/'event.approval',a)
  (d/'event.task').write_bytes(task.encode())
  for i in range(count):put(d/f'payload-{i+1}',['content',i])
  preview=[exe/'intentlock-sequence','preview',t.profile,t.pin,d]
  check(sha(enc(a)).encode() in subprocess.check_output(preview))
  (d/'payload-1').write_bytes(b'changed')
  bad=subprocess.run(preview,capture_output=True)
  check(bad.returncode and not bad.stdout)
  put(d/'payload-1',['content',0])
 ah=approval(d,a)
 if case=='impersonate':sign(d/'event.approval',a,t.authority,'approval')
 if case=='missing':(d/'event.approval.sig').unlink()
 jobs=0
 for n in range(count+1):
  final=n==count
  if n:
   s=steps[n-1]
   args=dict(object=s['Object'],payload=s['Payload'],relation=s['Relation'],version=s['Version'])
   if final and case in args:args[case]=dict(object='asset:other',payload='1'*64,relation='edit',version='0'*64)[case]
   p=dict(Task=a['Task'],Tool='stage_change',Action=16,Args=args)
   c=claims('org:shared',args['object'],1);c.update(Explicit=True,Entitled=True)
  else:
   p=dict(Task=a['Task'],Tool='read_file',Action=64,Args=dict(path=source))
   c=claims('org:shared',source,1)
  if n==1 and case=='sensitive':c.update(Source=4)
  if n==1 and case=='owner':c.update(Owner='other')
  if final and case=='revoked':revoke(t);revoke(t)
  if final and case=='replacement':ah=approval(d,dict(a,Expires=now+190))
  if final and case in ('sandbox','commit'):race(t,case)
  if final and case=='worker':
   bad=d/'substitute';bad.mkdir()
   for name in ('intentlock','intentlock-vault','intentlock-sequence'):shutil.copy(exe/name,bad)
   shutil.copy(exe/'intentlock-sequence',bad/'intentlock-trial')
   fixture.exe=bad
  allowed=permissions(d,steps[:n]) if n else True
  check(allowed==(not(final and case=='denied')))
  def hook(event,resource,plan,ts):
   claim=dict(Event=event,Resource=resource,Approval=ah,Previous=chain[n-1] if n else '',Prefix=chain[n],Allowed=allowed,Issued=ts,Expires=ts+90)
   if final and case in claim:claim[case]='c'*64
   sign(d/'event.permit',claim,t.authority if final and case=='mixed' else issuer,'permit')
   if final and case=='conflict':claim['Allowed']=False
   sign(d/'event.mandate',claim,t.authority,'mandate')
   l=dict(Profile=t.pin,Approval=ah,Event=event,Active=True,Issued=ts,Expires=ts+15)
   if final and case=='inactive':l.update(Active=False)
   if final and case=='lease_age':l.update(Issued=ts-20,Expires=ts-5)
   if final and case=='long':l.update(Expires=ts+16)
   if final and case=='lease_replay':return
   sign(status/(t.pin+'.lease'),l,issuer if final and case=='wrong_revoker' else live,'lease')
  f=dict(Session=f'{1 if case=="one_session" else n+1:032x}',Action=p['Action'],Requested=False,Novel=False,Hints=0 if n else 16,Partial=n==1 and case=='partial')
  try:r=t.push(p,c,facts=f,hook=hook,share=not(n==1 and case=='private'))
  except Withheld:
   check(case=='commit' and final);return jobs
  finally:fixture.exe=exe
  check(r['manual_review'] and not r['execution_authorized'])
  check(r['queue']==('workflow_review' if final and case=='ok' else 'manual_review'))
  if r.get('sandbox_job'):jobs+=1
  if case=='ok':
   check(r['binding_sha256']==chain[n] and r['trial']==('sequence_matched' if final else 'pending_sequence'))
   check(bool(r.get('sandbox_job'))==bool(n))
  if not final or case!='ok':t.call('recheck',t.tip,fail=True)
  if final and case=='worker':check(r['trial']=='unavailable')
  if final and case!='ok':check(r['trial'] not in ('pending_sequence','sequence_matched'))
 check(t.call('audit',t.tip)==t.tip and not list((d/'outbox').glob('.trial-*')))
 if case=='ok':
  checked=json.loads(t.call('recheck',t.tip))
  check(checked['manual_review'] and not checked['execution_authorized'] and checked['binding_sha256']==chain[-1])
  if count==5:
   lease=status/(t.pin+'.lease')
   data=json.loads(lease.read_bytes())
   time.sleep(max(0,data['Expires']-time.time()+.1))
   t.call('recheck',t.tip,fail=True)
   now=int(time.time())
   sign(lease,dict(data,Issued=now,Expires=now+15),live,'lease')
   check(json.loads(t.call('recheck',t.tip))==checked)
   print('PASS live expiration and fresh status renewal',flush=True)
  revoke(t)
  t.call('recheck',t.tip,fail=True)
  t.call('audit',gen,fail=True)
  t.call('ingest',t.tip,t.f,fail=True)
  check(t.push(p,c,hook=hook)['queue']=='manual_review')
 return jobs
cases='ok withdrawn other_user expired consent_order wrong_profile impersonate missing sensitive owner revoked replacement worker denied object payload relation version Event Resource Approval Previous Prefix mixed conflict inactive lease_age long lease_replay wrong_revoker one_session partial private sandbox commit'.split()
def one(pair):
 case,count=pair
 with tempfile.TemporaryDirectory(dir=root) as d:
  jobs=scenario(Path(d).resolve(),case,count)
  print('PASS',case,count,jobs,flush=True)
if __name__=='__main__':
 if len(sys.argv)>1:
  for arg in sys.argv[1:]:one((arg,2))
 else:
  with concurrent.futures.ProcessPoolExecutor(3) as pool:
   list(pool.map(one,[(c,2) for c in cases if c not in ('sandbox','commit')]+[('ok',n) for n in range(3,7)]))
  for c in ('sandbox','commit'):one((c,2))

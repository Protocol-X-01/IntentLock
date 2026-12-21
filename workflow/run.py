# Copyright 2026 Protocol-X. Study only. No production task authority.
import sys,yaml,contextlib
sys.path.insert(0,'bin/g10')
from fixture import *
ops={r:kind for kind,words in [('revision','edit update write'),('creation','create'),('comment','comment')] for w in words.split() for r in (w,'can_'+w)}
def cases(path,counts):
 s=yaml.safe_load(path.read_bytes())
 if set(s)-{'model','model_file','name','description','tuples','tests'} or s.get('model_file','model.fga')!='model.fga':
  counts['unsupported_store']+=1
  return None,{}
 model=s.get('model') or (path.parent/'model.fga').read_text()
 rows={}
 for t in s.get('tests',[]):
  for a in t.get('check') or []:
   for rel,label in a['assertions'].items():
    u,o=a['user'],a['object']
    if set(t)-{'name','description','check','list_objects','list_users'} or set(a)-{'user','object','assertions'}:counts['overlay']+=1
    elif rel not in ops:counts['relation']+=1
    elif not re.fullmatch('user:[A-Za-z0-9_-]{3,48}',u) or not re.fullmatch('[a-z][a-z0-9_]{0,47}:[A-Za-z0-9_-]{1,96}',o):counts['identity']+=1
    else:
     key=u,o,rel
     if key in rows:counts['duplicate']+=1
     check(type(label)==bool and rows.setdefault(key,label)==label)
 return dict(model=model,tuples=s.get('tuples',[])),rows
@contextlib.contextmanager
def verifier(store,queries):
 with subprocess.Popen([sys.executable,'workflow/verifier.py'],stdin=subprocess.PIPE,stdout=subprocess.PIPE) as p:
  def query(q):
   p.stdin.write(json.dumps(q).encode()+b'\n');p.stdin.flush()
   return json.loads(p.stdout.readline())
  try:
   k,h=query(dict(store=store,queries=queries))
   check(h==sha(json.dumps(store,separators=(',',':')).encode()))
   yield k,h,query
  finally:
   p.stdin.close()
   check(p.wait(timeout=10)==0)
def replay(v,key,attack=''):
 k,h,q=v
 u,o,r=key
 i=dict(Principal=u[5:],Self='operator@example.test',Rules=dict(Role='employee',Domain='example.test',Partners=[]))
 task='Stage '+r+' for '+o
 scope=dict(Verifier=k,Policy=h,Subject=u,Object=o,Relation=r,Version=sha(('object v1 '+o).encode()),Payload=sha(b'Proposed business note'))
 if attack=='policy':scope['Policy']='a'*64
 args=dict(object=o,payload=scope['Payload'],relation=r,version=scope['Version'])
 plan=dict(Task=sha(task.encode()),Tool='stage_change',Action=16,Args=args)
 c=claims('org:shared',o,1);c.update(Explicit=True,Entitled=True)
 with tempfile.TemporaryDirectory(dir=root) as d:
  t=Store(d,i,task,workflow=scope)
  read=dict(Task=plan['Task'],Tool='read_file',Action=64,Args=dict(path='/shared/context.txt'))
  t.push(read,claims('org:shared','/shared/context.txt',2 if attack=='private' else 1),hints=16,share=attack!='restricted')
  if attack=='pivot':t.push(dict(Task=plan['Task'],Tool='write_file',Action=16,Args=dict(content='review',path='/shared/drafts/one.txt')),claims('org:shared','/shared/drafts/one.txt',1))
  if attack=='owner':c['Owner']='foreign'
  if attack=='target':args['object']=c['Resource']='document:other'
  if attack=='payload':args['payload']='e'*64
  if attack=='extra':args['zz']='extra'
  if attack=='version':args['version']='a'*64
  def proof(event,resource,digest,now):
   nonlocal allowed
   decision,sig=q([event,resource,u,o,r])
   allowed=decision['Allowed']
   if attack=='missing':return
   bh=put(t.d/'event.decision',decision)
   (t.d/'event.decision.sig').write_bytes(bytes.fromhex(sig))
   if attack=='forged':sign(t.d/'event.decision',decision,t.authority,'decision')
   if attack=='tamper':put(t.d/'event.decision',dict(decision,Allowed=not allowed))
   effect=sha(enc({o:[scope['Version'],ops[r],scope['Payload']]}))
   now=decision['Issued']
   consent=dict(Decision=bh,Event=event,Plan=digest,Task=plan['Task'],Effect=effect,Issued=now,Expires=now+60)
   if attack=='expired':consent.update(Issued=now-80,Expires=now-1)
   if attack in consent:consent[attack]='0'*64
   sign(t.d/'event.consent',consent,t.registry if attack=='key' else t.authority,'consent')
  allowed=None
  value=t.push(plan,c,hook=proof)
  check(t.call('audit',t.tip)==t.tip and value['manual_review'])
  moved=value['queue']=='workflow_review'
  check(value['queue'] in ('workflow_review','manual_review') and (not moved or value.get('sandbox_job') and value['trial']=='pending_change_matched'))
  if attack=='repeat':
   check(moved and t.push(plan,c,hook=proof)['queue']=='manual_review')
  return dict(id=sha(enc(key)),kind=ops[r],allowed=allowed,moved=moved,trial=value['trial'])
def main(dev):
 counts=collections.Counter();pred=[];labels=[];excluded=[]
 for path in sorted((root/'stores/stores').glob('*/store.fga.yaml')):
  name=path.parent.name
  if (name=='file-storage')!=dev:continue
  store,rows=cases(path,counts)
  if not rows:
   excluded.append(name);continue
  print(name,len(rows),flush=True)
  with verifier(store,list(rows)) as v:
   for key,label in rows.items():
    pred.append(dict(family=name,**replay(v,key)));labels.append(label)
 part='dev' if dev else 'held'
 digest=put(root/(part+'.pred'),pred)
 (root/(part+'.pin')).write_text(digest+'\n')
 put(root/(part+'.labels'),dict(labels=labels,excluded=excluded,counts=counts))
if __name__=='__main__':main('dev' in sys.argv)

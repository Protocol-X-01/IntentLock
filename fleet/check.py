# Copyright 2026 Protocol-X. No live credentials or external cluster.
from cluster import *
sys.path.insert(0,'bin/g12')
from scenario import *
def asrole(role,i=0):
 return dict(os.environ,INTENTLOCK_FLEET_DIR=str(lab.d/role),INTENTLOCK_FLEET_ENDPOINT=lab.urls[i])
def run(t,role,i,cmd='recheck',fail=False):
 args=[exe/'intentlock-fleet',cmd,t.profile,t.pin]
 if cmd=='recheck':args.append(t.tip)
 p=subprocess.run(args,capture_output=True,timeout=8,env=asrole(role,i))
 if fail:check(p.returncode and not p.stdout);return
 check(not p.returncode)
 if cmd=='recheck':
  r=json.loads(p.stdout)
  check(r['manual_review'] and not r['execution_authorized'] and r['queue']=='workflow_review')
  return r
def renew(t,live):
 f=t.d/'status'/(t.pin+'.lease')
 now=int(time.time())
 sign(f,dict(json.loads(f.read_bytes()),Issued=now,Expires=now+15),live,'lease')
def start(count=2,case='ok'):
 d=Path(tempfile.mkdtemp(dir=lab.d))
 os.environ.update(asrole('brokerA'))
 return scenario(d,case,count,lab)
def signatures(t):
 for name,wrong,real in [('identity',t.consent,t.identity),('confirmation',t.identity,t.consent)]:
  f=t.d/'status'/(t.pin+'.'+name)
  data=json.loads(f.read_bytes())
  for v,key in [(data,wrong),(dict(data,Expires=1),real),(dict(data,Issued=data['Expires']+1),real)]:
   sign(f,v,key,name)
   run(t,'brokerB',1,fail=True)
  for k in list(data)[:3]:
   sign(f,dict(data,**{k:'a'*64}),real,name)
   run(t,'brokerB',1,fail=True)
  sign(f,data,real,name)
  run(t,'brokerB',1)
 print('PASS independent signature domains, signer swaps, expiry, binding and recovery',flush=True)
def recovery(t):
 # Simulate a separate, freshly provisioned stream with an unavailable coordinator.
 p=json.loads(t.profile.read_bytes())
 p['Stream']='recovery'
 for k in ('Outbox','Key'):
  p[k]+='-recovery';Path(p[k]).mkdir()
 p['Targets']=[x+'-recovery' for x in p['Targets']]
 for name in p['Targets']:Path(name).mkdir()
 p['Public']=subprocess.check_output([exe/'intentlock-vault','keygen',p['Key']]).decode().strip()
 f=t.d/'recovery';pin=put(f,p)
 def call(mode,prev,env):
  return subprocess.run([exe/'intentlock-fleet',mode,f,pin,prev],env=env,capture_output=True,timeout=10)
 r=call('init','genesis',asrole('outsider'))
 check(r.returncode and not r.stdout and len(list(Path(p['Outbox']).glob('*.signed')))==1)
 r=call('recover','genesis',asrole('brokerB',1))
 check(not r.returncode and r.stdout)
 check(call('recover','genesis',asrole('brokerA',0)).stdout==r.stdout)
 check(call('audit',r.stdout.decode().strip(),asrole('brokerB',2)).stdout==r.stdout)
 print('PASS interrupted commit, identical receipt recovery and cross-node audit',flush=True)
def main():
 t,ref,live=start()
 print('PASS end-to-end multi-host handoff',flush=True)
 env=asrole('brokerA');env['IL12_RACE_PROFILE']=str(t.profile)
 subprocess.run([home/'contest','-test.run=^TestContendedSlot$','-test.v'],env=env,check=True,timeout=30)
 renew(t,live)
 signatures(t)
 for role,cmd in [('brokerA','revoke'),('consent','revoke-identity'),('identity','revoke'),('outsider','recheck')]:
  run(t,role,0,cmd,True)
 check(run(t,'brokerB',2)==ref)
 for _ in range(2):run(t,'identity',1,'revoke-identity')
 for i in range(3):run(t,'brokerA',i,fail=True)
 print('PASS RBAC isolation and cross-node identity withdrawal',flush=True)
 recovery(t)
 for case in ('sandbox','commit'):
  start(2,case)
  print('PASS distributed withdrawal during',case,flush=True)
 t,ref,live=start(5)
 # Isolate one already-current replica while the remaining nodes commit a stop.
 laggard=lab.nodes[2]
 laggard.send_signal(signal.SIGSTOP)
 try:
  run(t,'brokerA',2,fail=True)
  renew(t,live)
  check(run(t,'brokerA',0)==ref)
  run(t,'consent',1,'revoke')
  run(t,'brokerB',0,fail=True)
 finally:laggard.send_signal(signal.SIGCONT)
 lab.wait()
 renew(t,live)
 run(t,'brokerB',2,fail=True)
 print('PASS isolated member, majority availability and catch-up denial',flush=True)
 t,ref,live=start(3)
 for l in lab.links:l.cut=True
 try:
  time.sleep(.6)
  with ThreadPoolExecutor(4) as pool:
   tasks=[pool.submit(run,t,'brokerB',i,'recheck',True) for i in range(3)]
   tasks.append(pool.submit(run,t,'consent',1,'revoke',True))
   for job in tasks:job.result()
 finally:
  for l in lab.links:l.cut=False
 lab.wait()
 renew(t,live)
 # A timeout is ambiguous. Explicitly retry withdrawal before any further use.
 run(t,'consent',2,'revoke')
 run(t,'consent',0,'revoke')
 for i in range(3):run(t,'brokerA',i,fail=True)
 print('PASS three-way peer partition, timeout, healing and retry',flush=True)
 for p in lab.nodes:p.terminate()
 for p in lab.nodes:p.wait(timeout=8)
 for i,p in enumerate(lab.nodes):
  with (lab.d/f'n{i}.log').open('ab') as log:
   lab.nodes[i]=subprocess.Popen(p.args,env={'GOMAXPROCS':'2'},stdout=log,stderr=log)
 lab.wait()
 renew(t,live)
 for i in range(3):run(t,'brokerB',i,fail=True)
 # Check the persisted key directly, then run a new positive workflow to rule out outage.
 k='/il12/consent/'+t.pin
 check(lab.ctl('consent','get',k,'--print-value-only',n=1).strip()==b'stopped')
 t,ref,live=start()
 check(run(t,'brokerA',2)==ref)
 print('PASS full cluster restart, durable revocation and new workflow',flush=True)
if __name__=='__main__':
 with cluster() as lab:main()

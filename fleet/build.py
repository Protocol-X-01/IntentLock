# Copyright 2026 Protocol-X.
from pathlib import Path
import os,shutil,subprocess,hashlib
os.environ.update(GOWORK='off',GOTOOLCHAIN='local',CGO_ENABLED='0')
subprocess.run(['sha256sum','--status','-c','sequence/freeze.sha256'],check=True)
g=Path('bin/g12/go')
g.mkdir(parents=True,exist_ok=True)
for f in Path('bin/g11/go').iterdir():
 if f.suffix=='.go' or f.name in ('go.mod','go.sum'):
  (g/f.name).write_text(f.read_text().replace('IntentLock/G11/','IntentLock/G12/'))
for f in Path('fleet/testdata').glob('*.go'):shutil.copy(f,g)
def patch(n,a,b):
 p=g/n;s=p.read_text()
 if s.count(a)!=1:raise ValueError(a)
 p.write_text(s.replace(a,b))
patch('journal.go','type profile struct {','type profile struct { Fleet Fleet;')
patch('journal.go','history-sequence-','history-fleet-')
patch('journal.go','if !p.routeValid()', 'if !p.fleetValid()||!p.routeValid()')
patch('journal.go','if len(a) == 3 && a[0] == "revoke"', 'if len(a)==3&&(a[0]=="revoke"||a[0]=="revoke-identity"){return stop(ctx,a[0],a[1],a[2])}; if len(a)==3&&a[0]=="local-stop"')
patch('journal.go','\n\t\t_, e = j.load(ctx)','\nvar state checkpoint; state, e = j.load(ctx); if e==nil&&!j.matches(ctx,exact(j.slot(state.Count),prev)+absent(j.slot(state.Count+1)),j.slot(state.Count)){return errClosed}')
patch('journal.go','action := "commit"', 'if !j.reserve(ctx,state.Count,next,recovery){return "",errClosed};action := "commit"')
patch('journal.go','if j.audit(ctx, next) == nil {','if j.audit(ctx,next)==nil && j.matches(ctx,exact(j.slot(state.Count),next)+absent(j.slot(state.Count+1)),j.slot(state.Count)){')
patch('sequence.go','if ok {\n\t\t\tdeadline =', 'if ok&&!j.current(ctx,c.Count-1,j.prev,m.Profile,gate.approval){return errClosed};if ok {\n deadline =')
patch('sequence.go','lock, e := gate.check()', 'if !j.current(ctx,c.Count,out.Receipt,m.Profile,gate.approval){return errClosed};lock,e:=gate.check()')
patch('review.go','lock, e := gate.check()', 'if !j.current(ctx,c.Count,j.prev,pin,c.Approval){return errClosed};lock,e:=gate.check()')
subprocess.run(['gofmt','-w',g],check=True)
for n in ('intentlock','intentlock-vault'):shutil.copy(Path('bin/g11')/n,g.parent)
def pin(n):return hashlib.sha256((g.parent/n).read_bytes()).hexdigest()
def build(n,*args):
 subprocess.run(['go','build','-buildvcs=false','-trimpath','-o','../'+n,*args],cwd=g,check=True)
 (g.parent/n).chmod(0o755)
build('intentlock-trial','worker.go','plan.go','templates.go','refund.go','change.go','batch.go','engine.go','common.go','policy.go')
flags=' '.join('-X main.'+k+'Pin='+pin('intentlock'+s) for k,s in [('worker','-trial'),('runner',''),('vault','-vault')])
build('intentlock-fleet','-ldflags',flags,'.')
s=Path('bin/g11/fixture.py').read_text().replace('bin/g11','bin/g12').replace('G11','G12').replace('history-sequence-','history-fleet-').replace('intentlock-sequence','intentlock-fleet')
s=s.replace('route=None','route=None,fleet=None').replace('dict(Route=route','dict(Fleet=fleet,Route=route')
(g.parent/'fixture.py').write_text(s)
s=Path('sequence/check.py').read_text().replace('bin/g11','bin/g12').replace('G11','G12').replace('intentlock-sequence','intentlock-fleet')
s=s[:s.index('  if count==5:')]+'''  return t,checked,live
 return t,None,live
'''
s=s.replace('def scenario(d,case,count=2):','def scenario(d,case,count,lab):').replace(' t=Store(d,profile,task,route=route)',""" identity=Ed25519PrivateKey.generate()
 consent=Ed25519PrivateKey.generate()
 fleet=dict(Cluster=lab.cluster,CA=sha((lab.d/'brokerA/ca.pem').read_bytes()),Identity=pub(identity),Consent=pub(consent),Endpoints=lab.urls)
 t=Store(d,profile,task,route=route,fleet=fleet)
 t.identity=identity;t.consent=consent""").replace(' ah=approval(d,a)',''' ah=approval(d,a)
 enrollment=dict(Tenant="lab",Principal=who,User=user,Issued=now-2,Expires=now+180)
 ih=sign(status/(t.pin+".identity"),enrollment,identity,"identity")
 sign(status/(t.pin+".confirmation"),dict(Identity=ih,Profile=t.pin,Approval=ah,Issued=now,Expires=now+180),consent,"confirmation")''')
s=s.replace('  final=n==count','''  final=n==count
  os.environ.update(INTENTLOCK_FLEET_DIR=str(lab.d/("brokerB" if n%2 else "brokerA")),INTENTLOCK_FLEET_ENDPOINT=lab.urls[n%3])''')
s=s.replace("'intentlock-vault','intentlock-fleet'","'intentlock-vault','intentlock-fleet','etcdctl'")
(g.parent/'scenario.py').write_text(s)
p=g.parent/'fixture.py'
p.write_text(p.read_text().replace("Stream='flow'","Stream='flow-'+d.name"))
p=g.parent/'scenario.py'
s=p.read_text().replace('identity=Ed25519PrivateKey.generate()',"""from cluster import Offline
 identity=Offline(lab.d/'identity')""").replace('consent=Ed25519PrivateKey.generate()',"""consent=Offline(lab.d/'consent')""")
s=s.replace("t.identity=identity;t.consent=consent","t.identity=identity;t.consent=consent;t.lab=lab")
s=s.replace("t.profile,t.pin],check=True,timeout=3","t.profile,t.pin],check=True,timeout=5,env=dict(os.environ,INTENTLOCK_FLEET_DIR=str(t.lab.d/'consent'),INTENTLOCK_FLEET_ENDPOINT=t.lab.urls[1])")
s=s.replace("   if when=='commit':","   if when in ('commit','sandbox'):")
s=s.replace("check(case=='commit' and final)","check(case in ('commit','sandbox') and final)")
p.write_text(s)

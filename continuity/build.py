# Copyright 2026 Protocol-X. Build the new broker without modifying frozen study binaries.
from pathlib import Path
import os,subprocess,hashlib,shutil
os.environ.update(GOWORK='off',GOTOOLCHAIN='local',CGO_ENABLED='0')
subprocess.run(['sha256sum','--status','-c','fleet/freeze.sha256'],check=True)
subprocess.run(["sha256sum","--status","-c","recovery/freeze.sha256"],check=True)
g=Path('bin/g14/go');g.mkdir(exist_ok=True,parents=True)
def upgrade(s):
 return s.replace('G12','G14').replace('/il12/','/il14/').replace('history-fleet-','history-handoff-').replace('intentlock-fleet','intentlock-handoff')
for f in Path('bin/g12/go').iterdir():
 if f.suffix=='.go' or f.name in ('go.mod','go.sum'):
  (g/f.name).write_text(upgrade(f.read_text()))
for f in Path('continuity/testdata').glob('*.go'):shutil.copy(f,g)
def patch(n,a,b):
 p=g/n;s=p.read_text()
 if s.count(a)!=1:raise ValueError(a)
 p.write_text(s.replace(a,b))
patch('journal.go','type profile struct {','type profile struct { Continuity Configuration;')
patch('journal.go','if !p.fleetValid()', 'if !p.configValid()||!p.fleetValid()')
patch('journal.go','if len(a) == 4 && a[0] == "preview"', '''if len(a)>0 {switch a[0]{case "freeze","attest","activate":return transfer(ctx,a)}}
 if len(a) == 4 && a[0] == "preview"''')
patch('live.go','"lease", &l','"lease-"+os.Getenv("IL14_GENERATION"), &l')
patch('quorum.go','dir := os.Getenv("INTENTLOCK_FLEET_DIR")','dir := os.Getenv("INTENTLOCK_FLEET_DIR"); if p.regional(){dir=os.Getenv("IL14_REGION_DIR")}')
patch('quorum.go','chosen != "" {','chosen != "" && !p.regional() {')
patch('quorum.go','ok, e := j.control(ctx, txn(prev+absent(k)', '''leader,region,err:=j.leader()
 if err!=nil{return false}
 ok, e := j.control(ctx, txn(leader+prev+absent(k)''')
patch('quorum.go','return ok || recovery && j.matches(ctx, prev+exact(k, next)+absent(j.slot(index+1)), k)', '''if !ok&&!(recovery&&j.matches(ctx,leader+prev+exact(k,next)+absent(j.slot(index+1)),k)){return false}
 return region.install(ctx,k,next)&&j.matches(ctx,leader+exact(k,next)+absent(j.slot(index+1)),k)''')
patch('quorum.go','return receipt.MatchString(tip) && nonzero(pin) && p.matches(ctx, exact(k, tip)+absent(p.slot(index+1))+absent(p.identityKey())+absent(consentKey(pin)), k)', '''leader,region,e:=p.leader()
 if e!=nil||!receipt.MatchString(tip)||!nonzero(pin){return false}
 cond:=exact(k,tip)+absent(p.slot(index+1))+absent(p.identityKey())+absent(consentKey(pin))
 prefix,ready,valid:=p.releaseState(index);return valid&&region.matches(ctx,ready+prefix+cond,k)&&p.matches(ctx,leader+prefix+cond,k)''')
patch('journal.go','j.audit(ctx, next) == nil && j.matches(ctx, exact(j.slot(state.Count), next)+absent(j.slot(state.Count+1)), j.slot(state.Count))','j.audit(ctx,next)==nil && j.reserve(ctx,state.Count,next,true)')
subprocess.run(['gofmt','-w',g],check=True)
for n in ('intentlock','intentlock-vault','etcdctl'):shutil.copy(Path('bin/g12')/n,g.parent)
def pin(n):return hashlib.sha256((g.parent/n).read_bytes()).hexdigest()
def build(n,*args):
 subprocess.run(['go','build','-buildvcs=false','-trimpath','-o','../'+n,*args],cwd=g,check=True)
 (g.parent/n).chmod(0o755)
build('intentlock-trial','worker.go','plan.go','templates.go','refund.go','change.go','batch.go','engine.go','common.go','policy.go')
flags=' '.join('-X main.'+k+'Pin='+pin('intentlock'+s) for k,s in [('worker','-trial'),('runner',''),('vault','-vault')])
build('intentlock-handoff','-ldflags',flags,'.')
# Lab-only adapters. No keys, example policies or server are distributed.
for name in ['fixture.py','scenario.py']:
 s=upgrade(Path('bin/g12',name).read_text()).replace('bin/g12','bin/g14')
 s=s.replace('fleet=None','fleet=None,continuity=None').replace('dict(Fleet=fleet','dict(Continuity=continuity,Fleet=fleet')
 s=s.replace('fleet=fleet)','fleet=fleet,continuity=lab.continuity)').replace('("brokerB" if n%2 else "brokerA")','"brokerA"')
 s=s.replace("else live,'lease')","else live,'lease-0')").replace('gen=t.tip','gen=t.tip;t.slots=[gen]').replace("  if r.get('sandbox_job')","  t.slots.append(t.tip)\n  if r.get('sandbox_job')")
 (g.parent/name).write_text(s)
s=upgrade(Path('fleet/cluster.py').read_text())
s=s.replace("'identity','consent'", "'transfer','observer','identity','consent'").replace("perms=[('readwrite','slot')", "perms=[('read','transfer'),('readwrite','slot')")
s=s.replace('    for mode,prefix in perms:',"""    if role in ('transfer','observer'):
     perms=[('read','slot'),('read','identity'),('read','consent'),('readwrite' if role=='transfer' else 'read','transfer')]
    for mode,prefix in perms:""")
(g.parent/'cluster.py').write_text(s)
p=g.parent/'cluster.py'
s=p.read_text().replace("'transfer','observer','identity'", "'transfer','observer','restorer','identity'")
s=s.replace('    for mode,prefix in perms:',"""    if role=='restorer':perms=[('readwrite',x) for x in ('slot','identity','consent','transfer')]
    for mode,prefix in perms:""")
p.write_text(s)
p=g.parent/'scenario.py'
s=p.read_text().replace("str(lab.d/\"brokerA\")","str(lab.d/('brokerB' if os.environ['IL14_GENERATION']=='1' else 'brokerA'))")
s=s.replace("else live,'lease-0'","else live,'lease-'+os.environ['IL14_GENERATION']")
s=s.replace("  t.slots.append(t.tip)","  t.slots.append(t.tip)\n  if n==1 and getattr(lab,'mid',None):lab.mid(t)")
p.write_text(s)
(g.parent/'drfixture.py').write_text(Path('recovery/check.py').read_text().split('def refused(')[0])
shutil.copy('bin/g13/intentlock-dr',g.parent)
patch('sequence_test.go','func TestRevocationLock(t *testing.T) {','func TestRevocationLock(t *testing.T) {\n\tt.Setenv("IL14_GENERATION", "0")')
patch('sequence_test.go','G14/lease/v1','G14/lease-0/v1')
subprocess.run(["gofmt","-w",g],check=True)

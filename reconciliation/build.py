# Copyright 2026 Protocol-X. Build a separate G9 study tree.
from pathlib import Path
import subprocess,os,hashlib,shutil
os.environ.update(GOWORK='off',GOTOOLCHAIN='local',CGO_ENABLED='0')
subprocess.run(['sha256sum','--status','-c','policy/freeze.sha256'],check=True)
g=Path('bin/g9/go')
g.mkdir(parents=True,exist_ok=True)
for f in Path('bin/g8/go').iterdir():
 if f.name in ('go.mod','go.sum') or f.suffix=='.go':shutil.copy(f,g)
for f in Path('reconciliation/testdata').glob('*.go'):shutil.copy(f,g)
def patch(name,*pairs):
 p=g/name;s=p.read_text().replace('IntentLock/G8/','IntentLock/G9/')
 for a,b in pairs:
  assert s.count(a)==1,a
  s=s.replace(a,b)
 p.write_text(s)
patch('journal.go',('type profile struct {','type profile struct { Settlement string; Refund RefundScope;'),('history-policy-','history-reconcile-'),('{1,48}','{1,45}'))
patch('registry.go',('if !j.identity().valid()', 'if !j.refundProfile()||!j.identity().valid()'))
patch('broker.go',('} else if !d.Review ||','''} else if d.Review&&j.Settlement!=""&&m.Facts.Action==Transfer{
 result,expires=j.reconcile(ctx,file,raw,m,&c,d,resource)
 } else if !d.Review ||'''))
patch('engine.go',('type checkpoint struct {','type checkpoint struct { Reconciled string;'),('if !c.Flow.valid()', 'if c.Reconciled!=""&&!validHex(c.Reconciled,32)||!c.Flow.valid()'))
patch('worker.go',('effect, ok := simulate(b)','effect, ok := simulate(b);if !ok{effect,ok=refundTrial(b)}'))
subprocess.run(['gofmt','-w',g],check=True)
for n in ('intentlock','intentlock-vault'):shutil.copy(Path('bin/g8')/n,g.parent)
def pin(n):return hashlib.sha256((g.parent/n).read_bytes()).hexdigest()
def build(n,*args):
 subprocess.run(['go','build','-buildvcs=false','-trimpath','-o','../'+n,*args],cwd=g,check=True)
 (g.parent/n).chmod(0o755)
build('intentlock-trial','worker.go','plan.go','templates.go','refund.go','engine.go','common.go','policy.go')
flags=' '.join('-X main.'+k+'Pin='+pin('intentlock'+s) for k,s in [('worker','-trial'),('runner',''),('vault','-vault')])
build('intentlock-reconcile','-ldflags',flags,'.')

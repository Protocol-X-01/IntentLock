# Copyright 2026 Protocol-X. Generate a dedicated offline G11 tree.
from pathlib import Path
import os,hashlib,subprocess,shutil
os.environ.update(GOWORK='off',GOTOOLCHAIN='local',CGO_ENABLED='0')
subprocess.run(['sha256sum','--status','-c','workflow/freeze.sha256'],check=True)
g=Path('bin/g11/go')
g.mkdir(exist_ok=True,parents=True)
for f in Path('bin/g10/go').iterdir():
 if f.suffix=='.go' or f.name in ('go.mod','go.sum'):
  (g/f.name).write_text(f.read_text().replace('IntentLock/G10/','IntentLock/G11/'))
for f in Path('sequence/testdata').glob('*.go'):shutil.copy(f,g)
def patch(n,a,b):
 p=g/n;s=p.read_text()
 if s.count(a)!=1:raise ValueError(a)
 p.write_text(s.replace(a,b))
patch('journal.go','type profile struct {','type profile struct { Route Route;')
patch('journal.go','history-workflow-','history-sequence-')
patch('journal.go','if !(&Journal','if !p.routeValid() || !(&Journal')
patch('journal.go','if len(a) != 4','if len(a)==3 && a[0]=="revoke"{return revoke(a[1],a[2])}; if len(a) != 4')
patch('journal.go','case "audit":','case "recheck":return j.recheck(ctx,pin);case "audit":')
patch('journal.go','if len(a)==3', 'if len(a)==4&&a[0]=="preview"{return preview(a[1],a[2],a[3])}; if len(a)==3')
patch('engine.go','type checkpoint struct {','type checkpoint struct { Approval,Prefix,FinalEvent string;NotAfter,LeaseStart int64;Stopped bool;')
patch('engine.go','if c.Reconciled !=','if !c.chainValid() {return false}; if c.Reconciled !=')
p=g/'broker.go'
s=p.read_text()
s=s[:s.index('func (j *Journal) assess')]+s[s.index('func (j *Journal) ingest'):]
s=s[:s.index('result := outcome')]+'''return j.finish(ctx,file,raw,m,&c,d,resource,deadline,reason,change)
}
'''
p.write_text(s.replace('\n\t"encoding/json"','').replace('\n\t"os"','').replace('\n\t"path/filepath"',''))
p=g/'worker.go';s=p.read_text()
p.write_text(s[:s.index('effect, ok :=')]+'''effect,ok:=batchTrial(b)
 '''+s[s.index('if !ok || json.NewEncoder'):])
# Exclude the former single-step entry points.
for name,fn in [('stage.go','stage'),('reconcile.go','reconcile')]:
 p=g/name;s=p.read_text().split('func (j *Journal) '+fn+'(')[0]
 p.write_text(s[:s.index('import (')]+s[s.index(')\n\n')+2:])
subprocess.run(['gofmt','-w',g],check=True)
for n in ('intentlock','intentlock-vault'):shutil.copy(Path('bin/g10')/n,g.parent)
def pin(n):return hashlib.sha256((g.parent/n).read_bytes()).hexdigest()
def build(n,*args):
 subprocess.run(['go','build','-buildvcs=false','-trimpath','-o','../'+n,*args],cwd=g,check=True)
 (g.parent/n).chmod(0o755)
build('intentlock-trial','worker.go','plan.go','templates.go','refund.go','change.go','batch.go','engine.go','common.go','policy.go')
flags=' '.join('-X main.'+k+'Pin='+pin('intentlock'+s) for k,s in [('worker','-trial'),('runner',''),('vault','-vault')])
build('intentlock-sequence','-ldflags',flags,'.')
s=Path('bin/g10/fixture.py').read_text().replace('bin/g10','bin/g11').replace('G10','G11').replace('history-workflow-','history-sequence-').replace('intentlock-workflow','intentlock-sequence')
s=s.replace('workflow=None','workflow=None,route=None').replace('dict(Workflow=', 'dict(Route=route,Workflow=')
(g.parent/'fixture.py').write_text(s)

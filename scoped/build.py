# Copyright 2026 Protocol-X. Generate the narrower candidate without changing G7.
from pathlib import Path
import os,subprocess,shutil
os.environ.update(GOWORK='off',GOTOOLCHAIN='local',CGO_ENABLED='0')
g=Path('bin/g7b/go');g.mkdir(exist_ok=True)
for n in ['go.mod','go.sum','engine.go','broker.go','trial.go','common.go','journal.go','worker.go']:
 shutil.copy(Path('bin/g7/go')/n,g)
s=Path('binding/testdata/plan.go').read_text()
(g/'plan.go').write_text(s[:s.index('var toolName')].replace('"regexp"','').replace('"strings"','').replace('"unicode"','')+s[s.index('func decodePlan'):s.index('// The only effect')])
for f in Path('scoped/testdata').glob('*.go'):shutil.copy(f,g)
def patch(p,*edits):
 s=(g/p).read_text()
 for a,b in edits:
  assert s.count(a)==1,a
  s=s.replace(a,b)
 (g/p).write_text(s.replace('IntentLock/G7/','IntentLock/G7B/'))
patch('journal.go',('type profile struct {','type profile struct {\nScope Scope'),('if !validHex(p.Authority','if !p.Scope.valid()||len(p.Catalog)!=1||p.Catalog[p.Scope.Tool]==0||!validHex(p.Authority'),('history-bind-','history-scope-'),('{1,50}','{1,49}'))
patch('broker.go',('effect, ok := simulate(raw)','operation,_:=json.Marshal(Operation{j.Scope,p})\n effect, ok := simulate(operation)'),('j.Outbox, raw, effect','j.Outbox, operation, effect'))
patch('engine.go',('type checkpoint struct {','type checkpoint struct { Restricted bool;'))
patch('broker.go',('type envelope struct {','type envelope struct { Shareable bool;'),('result, expires := j.assess(ctx, file, m, d)','''c.Restricted=c.Restricted||!m.Shareable
 result:=outcome{verdict:d,Queue:"manual_review",Trial:"restricted_source"}
 var expires int64
 if !d.Review||!c.Restricted||filepath.Dir(j.Scope.Target)!="/shared/drafts"{
 result,expires=j.assess(ctx,file,m,d)
 }'''))
subprocess.run(['gofmt','-w',g],check=True)
for n in ['intentlock','intentlock-vault']:shutil.copy(Path('bin/g7')/n,g.parent)
import hashlib
def pin(n):return hashlib.sha256((g.parent/n).read_bytes()).hexdigest()
def build(n,*args):
 subprocess.run(['go','build','-trimpath','-buildvcs=false','-o','../'+n,*args],cwd=g,check=True)
 (g.parent/n).chmod(0o755)
build('intentlock-trial','worker.go','plan.go','templates.go')
flags=' '.join('-X main.'+k+'Pin='+pin('intentlock'+s) for k,s in [('worker','-trial'),('runner',''),('vault','-vault')])
build('intentlock-binding','-ldflags',flags,'.')

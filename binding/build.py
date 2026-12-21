# Copyright 2026 Protocol-X. Isolated build against the frozen behavioural journal.
import os,shutil,hashlib,subprocess
from pathlib import Path
os.environ.update(GOWORK='off',GOTOOLCHAIN='local',CGO_ENABLED='0')
d=Path('bin/g7')
g=d/'go'
g.mkdir(parents=True,exist_ok=True)
for f in Path('binding/testdata').glob('*.go'):shutil.copy(f,g)
for n in ['go.mod','go.sum','common.go','journal.go','engine.go']:shutil.copy(Path('bin/g6/go')/n,g)
def change(n,*args):
 p=g/n
 s=p.read_text()
 for a,b in args:
  assert s.count(a)==1,a
  s=s.replace(a,b)
 p.write_text(s)
change('engine.go',('type checkpoint struct {','type checkpoint struct {\nAudit string'),('if c.Scope != scope','if c.Count>0&&!validHex(c.Audit,32)||c.Scope != scope'))
change('journal.go',('type profile struct {','type profile struct {\nAuthority string\nCatalog map[string]uint16'),('history-beh-','history-bind-'),('{1,51}','{1,50}'),('if !validHex(p.Monitor','if !validHex(p.Authority,32)||p.Authority==p.Public||p.Authority==p.Monitor||len(p.Catalog)==0||!validHex(p.Monitor'),('IntentLock/G6/v1/','IntentLock/G7/v1/'),('j.ingest(ctx, pin, a[4], p.Monitor)','j.ingest(ctx, pin, a[4])'))
subprocess.run(['gofmt','-w',g],check=True)
for f in ['intentlock','intentlock-vault']:shutil.copy(Path('bin/g5/candidate/bin')/f,d)
def pin(n):return hashlib.sha256((d/n).read_bytes()).hexdigest()
def build(n,*args):
 subprocess.run(['go','build','-buildvcs=false','-trimpath','-o','../'+n,*args],cwd=g,check=True)
 (d/n).chmod(0o755)
build('intentlock-trial','worker.go','plan.go','templates.go')
flags=' '.join('-X main.'+k+'Pin='+pin('intentlock'+s) for k,s in [('worker','-trial'),('runner',''),('vault','-vault')])
build('intentlock-binding','-ldflags',flags,'.')

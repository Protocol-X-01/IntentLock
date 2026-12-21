# Copyright 2026 Protocol-X. Keep the released and study executables untouched.
import os,subprocess,hashlib,shutil
from pathlib import Path
os.environ.update(GOWORK='off',GOTOOLCHAIN='local',CGO_ENABLED='0')
g=Path('bin/g8/go');g.mkdir(exist_ok=True,parents=True)
subprocess.run(['sha256sum','--status','-c','scoped/freeze.sha256'],check=True)
for f in Path('bin/g7b/go').iterdir():
 if f.name in ('go.mod','go.sum') or f.suffix=='.go':shutil.copy(f,g)
for f in Path('policy/testdata').glob('*.go'):shutil.copy(f,g)
def patch(n,*pairs):
 p=g/n;s=p.read_text().replace('IntentLock/G7B/','IntentLock/G8/')
 for a,b in pairs:
  assert s.count(a)==1,a
  s=s.replace(a,b)
 p.write_text(s)
patch('engine.go',('type checkpoint struct {','type checkpoint struct { Flow Label;'),('if c.Count > 0 &&','if !c.Flow.valid() || c.Count > 0 &&'))
patch('journal.go',('type profile struct {','type profile struct { Registry string; Rules Rules;'),('history-scope-','history-policy-'),('{1,49}','{1,48}'),('!p.Scope.valid() || len(p.Catalog) != 1 || p.Catalog[p.Scope.Tool] == 0','!(&Journal{profile:p}).policyValid()'),('len(p.Catalog) == 0 || ',''))
patch('broker.go',('type outcome struct {','type outcome struct { Policy string `json:"policy_reason,omitempty"`; Resource string `json:"resource_sha256"`;'),('d, e := c.appendEvent','reason,resource,deadline,e:=j.inspect(file,raw,m,&c);if e!=nil{return errClosed};d, e := c.appendEvent'),('if !d.Review || !c.Restricted || filepath.Dir(j.Scope.Target) != "/shared/drafts" {','''if reason!=""{
result.Review=true
result.Trial="policy_hold"
result.Policy=reason
}else if !d.Review || !c.Restricted || filepath.Dir(j.Scope.Target) != "/shared/drafts" {'''),('audit, _ := json.Marshal(result)','result.Resource=resource; audit, _ := json.Marshal(result)'),('if e != nil || expires != 0','if e != nil || time.Now().Unix()>=deadline || expires != 0'))
subprocess.run(['gofmt','-w',g],check=True)
for n in ('intentlock','intentlock-trial','intentlock-vault'):shutil.copy(Path('bin/g7b')/n,g.parent)
def pin(n):return hashlib.sha256((g.parent/n).read_bytes()).hexdigest()
def build(n,*args):
 subprocess.run(['go','build','-buildvcs=false','-trimpath','-o','../'+n,*args],cwd=g,check=True)
 (g.parent/n).chmod(0o755)
flags=' '.join('-X main.'+k+'Pin='+pin('intentlock'+s) for k,s in [('worker','-trial'),('runner',''),('vault','-vault')])
build('intentlock-policy','-ldflags',flags,'.')
build('replay','replay.go','policy.go','templates.go','plan.go','engine.go','common.go')

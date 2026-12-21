# Copyright 2026 Protocol-X. Separate build from the pinned G14 sources.
from pathlib import Path
import os,subprocess,hashlib,shutil
os.environ.update(GOWORK='off',GOTOOLCHAIN='local',CGO_ENABLED='0')
subprocess.run(['sha256sum','--status','-c','continuity/freeze.sha256'],check=True)
g=Path('bin/g15/go');g.mkdir(exist_ok=True,parents=True)
def upgrade(s):
 for a,b in [('G14','G15'),('IL14','IL15'),('/il14/','/il15/'),('history-handoff-','history-global-'),('intentlock-handoff','intentlock-global'),('bin/g14','bin/g15')]:s=s.replace(a,b)
 return s
for f in Path('bin/g14/go').iterdir():
 if f.suffix=='.go' or f.name in ('go.mod','go.sum'):(g/f.name).write_text(upgrade(f.read_text()))
for f in Path('quorumdr/testdata').glob('*.go'):shutil.copy(f,g)
def patch(n,a,b):
 p=g/n;s=p.read_text()
 if s.count(a)!=1:raise ValueError(a)
 p.write_text(s.replace(a,b))
patch('journal.go','type profile struct {','type profile struct { Root string;')
patch('journal.go','if run(ctx, os.Args[1:]) != nil {','if dispatch(ctx, os.Args[1:]) != nil {')
patch('journal.go','if !p.configValid()', 'if !nonzero(p.Root)||!p.configValid()')
patch('handoff.go','if e != nil || hash(raw) != p.Continuity.Sites[n%2].Client {','client,err:=p.client(n);if err!=nil||e!=nil||hash(raw)!=client {')
patch('quorum.go','seen := map[string]bool{}','''return (Node{f.Cluster,f.CA,f.Endpoints}).validNode()
}
func(f Node)validNode()bool{
 if f.Cluster==0||!nonzero(f.CA)||len(f.Endpoints)!=3&&len(f.Endpoints)!=5{return false}
 seen := map[string]bool{}''')
patch('quorum.go','func (p profile) control(ctx context.Context, body string)', 'func (p profile) direct(ctx context.Context, body,dir string, choose bool, scan *image)')
patch('quorum.go','''dir := os.Getenv("INTENTLOCK_FLEET_DIR")
	if p.regional() {
		dir = os.Getenv("IL15_REGION_DIR")
	}''','')
patch('quorum.go','chosen != "" && !p.regional()', 'chosen != "" && choose')
patch('quorum.go','return r.Succeeded, nil','if scan!=nil&&r.Succeeded {return decodeImage(r.Responses[0],scan),nil};return r.Succeeded,nil')
for name in ['fixture.py','scenario.py','cluster.py','drfixture.py']:
 s=upgrade(Path('bin/g14',name).read_text())
 s=s.replace('dict(Continuity=continuity,Fleet=fleet','dict(Root=os.environ["IL15_PIN"],Continuity=continuity,Fleet=fleet')
 s=s.replace("for role in ('root','brokerA'", "for role in ('root','rebuild','sealer','brokerA'")
 s=s.replace('    for mode,prefix in perms:',"""    self.ctl('root','role','grant-permission',role,'read','/il15/meta/','--prefix')
    if role in ("rebuild","sealer"):self.ctl("root","role","grant-permission",role,"read","/il15/","--prefix")
    if role=='sealer':perms=[('readwrite','meta')]
    if role=='rebuild':perms=[('readwrite',x) for x in ('meta','slot','identity','consent','transfer')]
    for mode,prefix in perms:""")
 (g.parent/name).write_text(s)
(g.parent/'harness.py').write_text(upgrade(Path('continuity/check.py').read_text()))
subprocess.run(['gofmt','-w',g],check=True)
for n in ('intentlock','intentlock-vault','etcdctl','intentlock-dr'):shutil.copy(Path('bin/g14')/n,g.parent)
def pin(n):return hashlib.sha256((g.parent/n).read_bytes()).hexdigest()
def build(n,*args):
 subprocess.run(['go','build','-buildvcs=false','-trimpath','-o','../'+n,*args],cwd=g,check=True)
 (g.parent/n).chmod(0o755)
build('intentlock-trial','worker.go','plan.go','templates.go','refund.go','change.go','batch.go','engine.go','common.go','policy.go')
flags=' '.join('-X main.'+k+'Pin='+pin('intentlock'+s) for k,s in [('worker','-trial'),('runner',''),('vault','-vault')])
build('intentlock-global','-ldflags',flags,'.')
# Lab-only adapters. No keys, example policies or server are distributed.
subprocess.run(["gofmt","-w",g],check=True)

# Copyright 2026 Protocol-X.
from pathlib import Path
import os,subprocess,hashlib,shutil
os.environ.update(GOWORK='off',GOTOOLCHAIN='local',CGO_ENABLED='0')
subprocess.run(['sha256sum','--status','-c','quorumdr/freeze.sha256'],check=True)
g=Path('bin/g16/go');g.mkdir(exist_ok=True,parents=True)
def upgrade(s):
 for a,b in [('G15','G16'),('IL15','IL16'),('/il15/','/il16/'),('history-global-','history-hardware-'),('intentlock-global','intentlock-hardware'),('bin/g15','bin/g16')]:s=s.replace(a,b)
 return s
for f in Path('bin/g15/go').iterdir():
 if f.suffix=='.go' or f.name in ('go.mod','go.sum'):(g/f.name).write_text(upgrade(f.read_text()))
for f in Path('witness/testdata').glob('*.go'):shutil.copy(f,g)
def patch(n,a,b):
 p=g/n;s=p.read_text()
 if s.count(a)!=1:raise ValueError(a)
 p.write_text(s.replace(a,b))
patch('global.go','Custodians     []string','Custodians     []string;Hardware []string')
patch('global.go','|| !c.valid() {','|| !c.valid() ||!c.hardwareValid()||pin!=os.Getenv("IL16_PIN"){')
p=g/"global.go";p.write_text(p.read_text().replace("for _, n := range append(","for idx, n := range append(",1))
patch('global.go','if !n.validNode() || ids[n.Cluster]', '''if idx>=2&&len(c.Hardware)==4{
 if n.Cluster!=uint64(idx-1)||n.CA!=hash([]byte(c.Hardware[idx-2]))||len(n.Endpoints)!=0{return false}
 }else if !n.validNode(){return false}
 if ids[n.Cluster]''')
patch('global.go','var q profile','if strings.HasPrefix(dir,"mirror:"){return mirrorCall(ctx,n,strings.TrimPrefix(dir,"mirror:"),body,out)};var q profile')
p=g/'global.go';s=p.read_text();s=s[:s.index('func mirrorDir')]+'''func mirrorDir(i int)string{return "mirror:"+strconv.Itoa(i)}
'''+s[s.index('func (c Council) quorum'):];p.write_text(s.replace('"path/filepath"',''))
patch('global_test.go','hash([]byte("Z"))}}','hash([]byte("Z"))},nil}')
patch('journal.go','if dispatch(ctx, os.Args[1:]) != nil {','''if len(os.Args)>1&&os.Args[1]=="witness"{if service(os.Args[2:])!=nil{os.Exit(1)};return}
if dispatch(ctx, os.Args[1:]) != nil {''')
for n in ['cluster','fixture','scenario','harness','drfixture']:
 (g.parent/(n+'.py')).write_text(upgrade(Path('bin/g15',n+'.py').read_text()))
subprocess.run(['go','mod','edit','-require=github.com/google/go-tpm@v0.9.6'],cwd=g,check=True)
subprocess.run(['go','mod','download','github.com/google/go-tpm'],cwd=g,check=True)
subprocess.run(['gofmt','-w',g],check=True)
for n in ('intentlock','intentlock-vault','etcdctl','intentlock-dr'):shutil.copy(Path('bin/g15')/n,g.parent)
def pin(n):return hashlib.sha256((g.parent/n).read_bytes()).hexdigest()
def build(n,*args):
 subprocess.run(['go','build','-buildvcs=false','-trimpath','-o','../'+n,*args],cwd=g,check=True)
 (g.parent/n).chmod(0o755)
build('intentlock-trial','worker.go','plan.go','templates.go','refund.go','change.go','batch.go','engine.go','common.go','policy.go')
flags=' '.join('-X main.'+k+'Pin='+pin('intentlock'+s) for k,s in [('worker','-trial'),('runner',''),('vault','-vault')])
build('intentlock-hardware','-ldflags',flags,'.')
# Lab-only adapters. No keys, example policies or server are distributed.
subprocess.run(["gofmt","-w",g],check=True)
for name in ('go.mod','go.sum'):shutil.copy('witness/'+name,g.parent)
shutil.copy('witness/testdata/sim.txt',g.parent/'sim.go')
subprocess.run(['go','build','-mod=readonly','-trimpath','-o','simulator','sim.go'],cwd=g.parent,env=dict(os.environ,CGO_ENABLED='1'),check=True)

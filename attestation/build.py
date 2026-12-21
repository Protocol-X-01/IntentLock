# Copyright 2026 Protocol-X.
from pathlib import Path
import os,subprocess,hashlib,shutil
os.environ.update(GOWORK='off',GOTOOLCHAIN='local',CGO_ENABLED='0')
subprocess.run(['sha256sum','--status','-c','witness/freeze.sha256'],check=True)
g=Path('bin/g17/go');g.mkdir(exist_ok=True,parents=True)
def upgrade(s):
 for a,b in [('G16','G17'),('IL16','IL17'),('/il16/','/il17/'),('history-hardware-','history-attested-'),('intentlock-hardware','intentlock-attested'),('bin/g16','bin/g17')]:s=s.replace(a,b)
 return s
for f in Path('bin/g16/go').iterdir():
 if f.suffix=='.go' or f.name in ('go.mod','go.sum'):(g/f.name).write_text(upgrade(f.read_text()))
for f in Path('attestation/testdata').glob('*.go'):shutil.copy(f,g)
def patch(n,a,b):
 p=g/n;s=p.read_text()
 if s.count(a)!=1:raise ValueError(a)
 p.write_text(s.replace(a,b))
patch('journal.go','func main() {','func main() {if len(os.Args)==2&&os.Args[1]=="probe"{if !probe(){os.Exit(1)};return}')
patch('global.go','type Council struct {','type Council struct { Platforms []Platform;')
patch('global.go','!c.hardwareValid()', '!c.hardwareValid()||!c.platformsValid()')
patch('global_test.go','c := Council{node(1)','c := Council{nil,node(1)')
patch('device.go','type device struct {','type device struct { platform Platform;policy,akAuth []byte;')
patch('device.go','clear(d.auth)','clear(d.auth);clear(d.akAuth)')
patch('device.go','t.FlagSignerDefault&^t.FlagRestricted|t.FlagNoDA','t.FlagSignerDefault&^(t.FlagRestricted|t.FlagUserWithAuth)|t.FlagNoDA')
patch('device.go','key, e := p.Key()', '''d.policy=p.AuthPolicy
 d.akAuth,e=readPrivate(filepath.Join(path,"ak.auth"),32)
 if e!=nil||len(d.akAuth)!=32||bytes.Equal(d.akAuth,make([]byte,32))||bytes.Equal(d.akAuth,d.auth[:32])||bytes.Equal(d.akAuth,d.auth[32:])||len(d.policy)!=32{return errClosed}
 key, e := p.Key()''')
patch('device.go','func (d *device) sign(', 'func (d *device) signLocal(')
patch('device.go','s, e := t.Sign(d.rw, signHandle,','session,e:=d.session();if e!=nil{return nil,e};defer t.FlushContext(d.rw,session); s, e := t.SignWithSession(d.rw, session,signHandle,')
patch('service.go','|| !c.valid() {','|| !c.valid() ||d.bind(c)!=nil{')
patch('service.go','!verifyTPM(r.Keys[i]', '!c.attested(r.Keys[i]')
p=g/'rotation.go';p.write_text(p.read_text().replace('verifyTPM(','c.attested(').replace('func locked(', 'func (c Council) locked(').replace('!locked(', '!c.locked(').replace('256<<10','1<<20'))
for n in ['cluster','fixture','scenario','harness','drfixture']:
 (g.parent/(n+'.py')).write_text(upgrade(Path('bin/g16',n+'.py').read_text()))
subprocess.run(['gofmt','-w',g],check=True)
for n in ('intentlock','intentlock-vault','etcdctl','intentlock-dr'):shutil.copy(Path('bin/g16')/n,g.parent)
def pin(n):return hashlib.sha256((g.parent/n).read_bytes()).hexdigest()
def build(n,*args):
 subprocess.run(['go','build','-buildvcs=false','-trimpath','-o','../'+n,*args],cwd=g,check=True)
 (g.parent/n).chmod(0o755)
build('intentlock-trial','worker.go','plan.go','templates.go','refund.go','change.go','batch.go','engine.go','common.go','policy.go')
flags=' '.join('-X main.'+k+'Pin='+pin('intentlock'+s) for k,s in [('worker','-trial'),('runner',''),('vault','-vault')])
build('intentlock-attested','-ldflags',flags,'.')
# Lab-only adapters. No keys, example policies or server are distributed.
subprocess.run(["gofmt","-w",g],check=True)
for name in ('go.mod','go.sum'):shutil.copy('attestation/'+name,g.parent)
shutil.copy('attestation/testdata/sim.txt',g.parent/'sim.go')
subprocess.run(['go','build','-mod=readonly','-trimpath','-o','simulator','sim.go'],cwd=g.parent,env=dict(os.environ,CGO_ENABLED='1'),check=True)

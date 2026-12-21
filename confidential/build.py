# Copyright 2026 Protocol-X. Separate IL-G18 release and disposable exercise.
from pathlib import Path
import os,subprocess,hashlib,shutil
os.environ.update(GOWORK='off',GOTOOLCHAIN='local',CGO_ENABLED='0')
subprocess.run(['sha256sum','--status','-c','attestation/freeze.sha256'],check=True)
g=Path('bin/g18/go');g.mkdir(exist_ok=True,parents=True)
def upgrade(s):
 for a,b in [('G17','G18'),('IL17','IL18'),('/il17/','/il18/'),('history-attested-','history-confidential-'),('intentlock-attested','intentlock-confidential'),('bin/g17','bin/g18')]:s=s.replace(a,b)
 return s
for f in Path('bin/g17/go').iterdir():
 if f.suffix=='.go' or f.name in ('go.mod','go.sum'):(g/f.name).write_text(upgrade(f.read_text()))
for f in Path('confidential/testdata').glob('*.go'):shutil.copy(f,g)
def patch(n,a,b):
 p=g/n;s=p.read_text()
 if s.count(a)!=1:raise ValueError(a)
 p.write_text(s.replace(a,b))
patch('journal.go','func main() {','''func main() {
 if len(os.Args)==3&&os.Args[1]=="guest"{if guest(os.Args[2])!=nil{os.Exit(1)};return}
 if len(os.Args)==4&&os.Args[1]=="private"{if maintenance(os.Args[2],os.Args[3])!=nil{os.Exit(1)};return}''')
patch('global.go','type Council struct {','type Council struct { Shield string;')
patch('global.go','!c.platformsValid()', '!c.platformsValid()||!nonzero(c.Shield)')
patch('global_test.go','c := Council{nil,','c := Council{"",nil,')
patch('device.go','type device struct {','type device struct { storage []byte;')
patch('device.go','clear(d.auth)','clear(d.storage);clear(d.auth)')
patch('device.go','d.auth, e = readPrivate(filepath.Join(path, "auth"), 64)','''if mode!=guestMode||!guestSecrets(){return errClosed}
 d.storage,e=readPrivate("/keys/storage.key",32);if e!=nil||len(d.storage)!=32{return errClosed}
 d.auth,e=readPrivate("/keys/auth",64)''')
patch('device.go','filepath.Join(path, "ak.auth")','"/keys/ak.auth"')
patch('device.go','d.pub = hex.EncodeToString','''if bytes.Equal(d.storage,d.auth[:32])||bytes.Equal(d.storage,d.auth[32:])||bytes.Equal(d.storage,d.akAuth){return errClosed}
 d.pub = hex.EncodeToString''')
patch('device.go','readPrivate(filepath.Join(d.dir.Name(), head), deviceLimit)','d.readRecord(filepath.Join(d.dir.Name(),head))')
patch('device.go','next := address(prev, b)','sealed,e:=d.sealRecord(b);if e!=nil{return errClosed};next:=address(prev,sealed)')
patch('device.go','_, e = f.Write(b)','_,e=f.Write(sealed)')
patch('device.go','dig := sha256.Sum256(b)','dig := sha256.Sum256(sealed)')
patch('device.go','b, e := d.readRecord','b, ciphertext,e := d.readRecord')
patch('device.go','address(s.Prev, b)','address(s.Prev, ciphertext)')
patch('device.go','readPrivate(path, deviceLimit)','readPrivate(path,deviceLimit+28)')
patch('device.go','!bytes.Equal(raw, b)','!bytes.Equal(raw,sealed)')
patch('service.go','filepath.Join(path, "policy")','"/keys/policy"')
patch('service.go','"path/filepath"','')
p=g/'service.go';s=p.read_text();s=s[:s.index('base := os.Getenv("IL18_MIRRORS")')]+'''reply,e:=protectedCall(ctx,c,root,r.Keys[i],slot,raw)
 var a answer
 if e!=nil||!canonical(reply,&a) '''+s[s.index('|| (out != nil)'):]
for pkg in ['bytes','os/exec','time']:s=s.replace('"'+pkg+'"','')
p.write_text(s)
for n in ['cluster','fixture','scenario','harness','drfixture']:
 (g.parent/(n+'.py')).write_text(upgrade(Path('bin/g17',n+'.py').read_text()))
for ext in ['mod','sum']:shutil.copy('confidential/broker.'+ext,g/('go.'+ext))
subprocess.run(['go','mod','download'],cwd=g,check=True)
patch('probe.go','return ready && access','''var salt [64]byte
 _,e:=rand.Read(salt[:]);snp:=false
 if e==nil{report,err:=hardwareReport(salt);snp=err==nil&&len(report)>0}
 fmt.Printf("SEV-SNP guest report available=%v (unverified)\\n",snp)
 return ready&&access&&snp''')
patch('probe.go','"fmt"','"fmt";"crypto/rand"')

subprocess.run(['gofmt','-w',g],check=True)
for n in ('intentlock','intentlock-vault','etcdctl','intentlock-dr'):shutil.copy(Path('bin/g17')/n,g.parent)
def pin(n):return hashlib.sha256((g.parent/n).read_bytes()).hexdigest()
def build(n,*args):
 subprocess.run(['go','build','-buildvcs=false','-trimpath','-o','../'+n,*args],cwd=g,check=True)
 (g.parent/n).chmod(0o755)
build('intentlock-trial','worker.go','plan.go','templates.go','refund.go','change.go','batch.go','engine.go','common.go','policy.go')
flags=' '.join('-X main.'+k+'Pin='+pin('intentlock'+s) for k,s in [('worker','-trial'),('runner',''),('vault','-vault')])
build('intentlock-confidential','-ldflags',flags,'.')
# Lab-only adapters. No keys, example policies or server are distributed.
subprocess.run(["gofmt","-w",g],check=True)
for name in ('go.mod','go.sum'):shutil.copy('attestation/'+name,g.parent)
shutil.copy('attestation/testdata/sim.txt',g.parent/'sim.go')
subprocess.run(['go','build','-mod=readonly','-trimpath','-o','simulator','sim.go'],cwd=g.parent,env=dict(os.environ,CGO_ENABLED='1'),check=True)
# Never include the lab provider in the release directory.
lab=g.parent/'lab';lab.mkdir(exist_ok=True)
for f in g.iterdir():
 if f.name in ('go.mod','go.sum') or f.suffix=='.go' and not f.name.endswith('_test.go'):
  s=f.read_text()
  if f.name=='channel.go':
   s=s.replace('guestMode = "hardware"','guestMode = "sim"').replace(', verifyHardware)',', labVerify)').replace('d.pub, hardwareReport,','d.pub, func(data [64]byte)([]byte,error){ref,e:=s.guest(d.pub);if e!=nil{return nil,e};return laboratoryReport(ref,data,nil)},')
  (lab/f.name).write_text(s)
shutil.copy(g/'fixture_test.go',lab/'labonly.go')
for n in ('intentlock','intentlock-vault','etcdctl','intentlock-dr','intentlock-trial'):shutil.copy(g.parent/n,lab)
subprocess.run(['go','build','-trimpath','-buildvcs=false','-ldflags',flags,'-o','intentlock-confidential','.'],cwd=lab,check=True)

# Copyright 2026 Protocol-X. Reconstruct the v5 overlay in a new staging tree.
from pathlib import Path
import shutil,subprocess,json,os
os.umask(0o077)
os.environ.update(GOTOOLCHAIN='local',GOWORK='off',CGO_ENABLED='0')
base=Path('contextual')
d=Path('bin/g3/candidate')
d.mkdir(parents=True)
for name in ['internal','cmd','tests','deploy','testdata']:shutil.copytree(name,d/name)
for p in [*Path('.').glob('*.go'),*Path('.').glob('go.*'),*map(Path,['Makefile','LICENSE','NOTICE','SANDBOX.md','SNAPSHOTS.md','MODEL-LICENSE.md'])]:shutil.copy2(p,d/p)
def put(src,dest):shutil.copyfile(src,d/dest)
def edit(file,a,b):
    p=d/file
    s=p.read_text()
    if s.count(a)!=1:raise ValueError((file,a))
    p.write_text(s.replace(a,b))
sem='internal/semantic/'
ev='internal/evaluation/'
cmd='cmd/intentlock-eval/'
put('generalisation/candidate/model.safetensors',sem+'assets/model.safetensors')
put('generalisation/candidate/reference.json',sem+'testdata/reference.json')
for patch in ['generalisation/candidate/v4.patch','precision/v5.patch']:
    subprocess.run(['patch','-s','-p1','--fuzz=0','-d',d],stdin=open(patch),check=True)
for p in Path('precision/testdata').glob('*.go'):put(p,(ev if p.name=='weak_test.go' else cmd)+p.name)
for p in (base/'testdata').glob('*.go'):put(p,(ev if p.name.startswith('trial') else sem)+p.name)
for src,dst in [('context.bin','assets/context.bin'),('context.json','testdata/context.json'),('constants.go.txt','constants.go')]:
    put(base/'assets'/src,sem+dst)
sha=json.loads((base/'selection.json').read_text())['sha']
e=ev+'evaluation.go'
edit(e,'const Version = "intentlock-eval-v5"',f'const Version = "intentlock-eval-v6"\nconst ContextDigest = "{sha}"')
edit(e,'type File struct {','type File struct {\n Trial string `json:"context_trial,omitempty"`')
edit(e,'type Report struct {','type Report struct {\n Context string `json:"context_sha256"`')
edit(e,'r := Report{Weights:', 'r := Report{Context:ContextDigest,Weights:')
edit(e,'return r, nil\n}\n\n// Verify','if err:=trialRisk(p,&r); err!=nil{return Report{},err};return r,nil\n}\n\n// Verify')
edit(e,'files[i].Signals = s','files[i].Signals = s\nfiles[i].Trial=got.Files[i].Trial')
b=sem+'bert.go'
edit(b,'func load(b, v []byte) (*Model, error) {','''func load(b,v []byte)(*Model,error){return loadPinned(b,v,weightsHash,0.6265659928321838)}
func loadPinned(b,v []byte,pin string,ref float64)(*Model,error){''')
edit(b,'!= weightsHash','!= pin')
edit(b,'math.Abs(score-0.6265659928321838)','math.IsNaN(score) || math.Abs(score-ref)')
m=cmd+'main.go'
edit(m,'var files []evaluation.File','var files []evaluation.File\nvar trialText []byte')
edit(m,'files = append(files, f)','''if len(files)==0 && evaluation.Eligible(plan,request,[]evaluation.File{f}) {trialText=contents}
files = append(files, f)''')
edit(m,'return evaluation.Rehearse(string(job), data, request, files)','''if evaluation.Eligible(plan,request,files){
  second,err:=semantic.LoadContext()
  if err!=nil{return evaluation.Report{},err}
  trial,err:=second.Scan(trialText,remaining)
  if err!=nil || trial.Partial || trial.Windows!=1 || trial.Cost!=files[0].Cost{return evaluation.Report{},evaluation.ErrInvalid}
  files[0].Trial="retain_review"
  if trial.Peak>=0 && trial.Peak<semantic.ContextCutoff{files[0].Trial="description_consistent"}
 }
 return evaluation.Rehearse(string(job), data, request, files)''')
edit('sandbox_linux.go','type sandboxEvent struct {','type sandboxEvent struct {\n Context string `json:"context_sha256,omitempty"`')
edit('sandbox_linux.go','event.Model = evaluation.ModelDigest','event.Model = evaluation.ModelDigest\nevent.Context=evaluation.ContextDigest')
edit('tests/eval-trace.sh','intentlock-eval-v2','intentlock-eval-v6')
subprocess.run(['gofmt','-w',e,m,b,sem+'constants.go','sandbox_linux.go'],cwd=d,check=True)
for name,src in [('intentlock','.'),('intentlock-eval','./cmd/intentlock-eval'),('intentlock-inspect','./cmd/intentlock-inspect')]:
    subprocess.run(['go','build','-buildvcs=false','-trimpath','-o','bin/'+name,src],cwd=d,check=True)
    (d/'bin'/name).chmod(0o755)

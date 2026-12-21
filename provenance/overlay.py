# Copyright 2026 Protocol-X. Build a separate v7 overlay on locked v6-advisory.
from pathlib import Path
import os,shutil,subprocess
os.environ.update(GOWORK='off',GOTOOLCHAIN='local',CGO_ENABLED='0')
base=Path('bin/g4')
d=base/'candidate'
d.mkdir()
for name in ['internal','cmd','testdata','tests','deploy']:shutil.copytree('bin/g3/advisory/'+name,d/name)
for f in Path('bin/g3/advisory').glob('*'):
 if f.is_file():shutil.copy2(f,d/f.name)
def edit(file,a,b):
 p=d/file
 s=p.read_text()
 if s.count(a)!=1:raise ValueError((file,a))
 p.write_text(s.replace(a,b))
ev='internal/evaluation/evaluation.go'
cmd='cmd/intentlock-eval/main.go'
for f in Path('provenance/testdata').glob('*.go'):
 shutil.copy2(f,d/('internal/evaluation' if f.name.startswith('correlation') else 'cmd/intentlock-eval')/f.name)
edit(ev,'intentlock-eval-v6-advisory','intentlock-eval-v7')
edit(ev,'type Report struct {','type Report struct {\nCross *Correlation `json:"cross_file,omitempty"`')
edit(ev,'b, e := json.Marshal(want)','''plan,e:=Parse(data)
 if e!=nil || want.Correlate(plan,got.Cross)!=nil{return Report{},ErrInvalid}
 b, e := json.Marshal(want)''')
edit(cmd,'var trialText []byte','var trialText []byte\nvar pieces,names [][]byte')
edit(cmd,'files = append(files, f)','''if plan.Intent=="inspect tool description" && len(pieces)<17 {pieces=append(pieces,contents);names=append(names,[]byte(name))}
 files = append(files, f)''')
edit(cmd,'return evaluation.Rehearse(string(job), data, request, files)','''report,err:=evaluation.Rehearse(string(job),data,request,files)
 if err!=nil{return evaluation.Report{},err}
 if len(pieces)>1 {
    c,err:=correlate(model,pieces,names,remaining)
    if err!=nil{return evaluation.Report{},err}
    if err=report.Correlate(plan,c);err!=nil{return evaluation.Report{},err}
 }
 return report,nil''')
edit('tests/eval-trace.sh','intentlock-eval-v6-advisory','intentlock-eval-v7')
subprocess.run(['gofmt','-w',ev,cmd],cwd=d,check=True)
for exe,src in [('intentlock','.'),('intentlock-eval','./cmd/intentlock-eval'),('intentlock-inspect','./cmd/intentlock-inspect')]:
 subprocess.run(['go','build','-buildvcs=false','-trimpath','-o','bin/'+exe,src],cwd=d,check=True)
 (d/'bin'/exe).chmod(0o755)

# Copyright 2026 Protocol-X. See LICENSE.
from pathlib import Path
import shutil,subprocess,os,hashlib,sys
os.environ.update(GOWORK="off",GOTOOLCHAIN="local",CGO_ENABLED="0")
base=Path('bin/g5')
c=base/'candidate'
g=base/'gateway'
b=c/'bin'
src=Path('history/testdata')
def edit(p,*changes):
    s=p.read_text()
    for a,z in changes:
        assert s.count(a)==1,a
        s=s.replace(a,z)
    p.write_text(s)
def build(d,name,target,flags=[]):
    out=b/name
    subprocess.run(['go','build','-buildvcs=false','-trimpath',*flags,'-o',out.resolve(),target],cwd=d,check=True)
    out.chmod(0o755)
def pin(n):return hashlib.sha256((b/n).read_bytes()).hexdigest()
fields='Links []Link `json:"links,omitempty"`\nClipped bool `json:"clipped,omitempty"`\n'
if 'gateway' not in sys.argv:
    if c.exists():sys.exit('Existing candidate preserved. Use gateway to rebuild just the broker or move bin/g5 aside.')
    shutil.copytree('bin/g4/candidate',c,ignore=shutil.ignore_patterns('bin'))
    b.mkdir()
    ev=c/'internal/evaluation'
    shutil.copy(src/'links.go',ev)
    edit(ev/'evaluation.go',('intentlock-eval-v7','intentlock-eval-v8'),('type File struct {','type File struct {\n'+fields),
         ('cost := got.Intent.Cost','remaining:=MaxLinks\ncost := got.Intent.Cost'),
         ('files[i].Trial = got.Files[i].Trial','''files[i].Trial = got.Files[i].Trial
         f:=got.Files[i]
         remaining-=len(f.Links)
         if remaining<0||f.Opaque&&(len(f.Links)>0||f.Clipped){return Report{},ErrInvalid}
         for j,l:=range f.Links{if !l.Valid()||j>0&&l<=f.Links[j-1]{return Report{},ErrInvalid}}
         files[i].Links,files[i].Clipped=f.Links,f.Clipped'''))
    edit(c/'cmd/intentlock-eval/main.go',('var files []evaluation.File','linkBudget:=evaluation.MaxLinks\nvar files []evaluation.File'),('if !f.Opaque {','if !f.Opaque {\nf.Links,f.Clipped=evaluation.Extract(contents,linkBudget)\nlinkBudget-=len(f.Links)'))
    subprocess.run(['gofmt','-w',ev/'evaluation.go',c/'cmd/intentlock-eval/main.go'],check=True)
    build(c,'intentlock','.')
    for n in ['intentlock-eval','intentlock-inspect','intentlock-vault']:build(c,n,'./cmd/'+n)

if 'worker' in sys.argv:sys.exit()
subprocess.run(['sha256sum','-c','history/worker.sha256'],check=True)
g.mkdir(exist_ok=True)
for p in g.glob('*.go'):
    if p.name not in {'policy.go','review.go','sandbox.go'} and not (src/p.name).exists():sys.exit('Unexpected gateway source')
for n in ['go.mod','go.sum','policy.go','review.go','sandbox.go']:shutil.copy(Path('provenance')/n,g)
for p in src.glob('*.go'):shutil.copy(p,g)
edit(g/'links.go',('package evaluation','package main'))
edit(g/'sandbox.go',('intentlock-eval-v7','intentlock-eval-v8'),('type fileEvidence struct {','type fileEvidence struct {\n'+fields))
edit(g/'review.go',('type Trace struct {','type Trace struct {\nHistory Decision `json:"history"`'),('type session struct {','type session struct {\njournal *Journal'),('if persist(audit, t) != nil','''start=time.Now()
if s.journal.record(ctx,s.scope,all,&t)!=nil{return fail()}
t.stage("history",start,"")
if persist(audit, t) != nil'''))
subprocess.run(['gofmt','-w',g],check=True)
flags=' '.join('-X main.'+key+'Pin='+pin('intentlock'+suffix) for key,suffix in [('runner',''),('worker','-eval'),('vault','-vault')])
if 'coverage' in sys.argv:build(g,'correlate-cover','.', ['-cover','-ldflags',flags])
else:build(g,'intentlock-correlate','.', ['-ldflags',flags])

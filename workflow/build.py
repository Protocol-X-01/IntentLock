# Copyright 2026 Protocol-X
from pathlib import Path
import hashlib
import os,shutil,subprocess
os.environ.update(GOWORK='off',GOTOOLCHAIN='local',CGO_ENABLED='0')
subprocess.run(['sha256sum','--status','-c','reconciliation/freeze.sha256'],check=True)
g=Path('bin/g10/go')
g.mkdir(exist_ok=True,parents=True)
for f in Path('bin/g9/go').iterdir():
 if f.suffix=='.go' or f.name in ('go.mod','go.sum'):
  (g/f.name).write_text(f.read_text().replace('IntentLock/G9/','IntentLock/G10/'))
for f in Path('workflow/testdata').glob('*.go'):shutil.copy(f,g)
def patch(n,a,b):
 p=g/n;s=p.read_text()
 assert s.count(a)==1,a
 p.write_text(s.replace(a,b))
patch('journal.go','type profile struct {','type profile struct { Workflow WorkflowScope;')
patch('journal.go','history-reconcile-','history-workflow-')
patch('registry.go','if !j.refundProfile()', 'if !j.workflowValid() || !j.refundProfile()')
patch('policy.go','switch p.Tool {\n\tcase "list_files"', '''switch p.Tool {
 case "stage_change":
  if !c.Explicit || !c.Entitled || c.Source!=Business || history & ^Business!=0 || c.Owner!="org:shared" || c.Resource!=a.text("object") || semantic(task)!=0 {return "workflow_scope"}
 case "list_files"''')
patch('broker.go','} else if d.Review && j.Settlement', '''} else if change {
 result,expires=j.stage(ctx,file,raw,m,&c,d,resource)
 } else if d.Review && j.Settlement''')
# Dispatch on the plan already verified by inspect. Never re-read to decide which gate applies.
patch('registry.go','reason := evaluate','*change = p.Tool=="stage_change"; reason := evaluate')
patch('registry.go','c *checkpoint)', 'c *checkpoint, change *bool)')
patch('broker.go','reason, resource, deadline, e := j.inspect(file, raw, m, &c)','var change bool; reason, resource, deadline, e := j.inspect(file, raw, m, &c,&change)')
patch('worker.go','if !ok || json.NewEncoder','if !ok {effect,ok=changeTrial(b)}; if !ok || json.NewEncoder')
subprocess.run(['gofmt','-w',g],check=True)
for n in ('intentlock','intentlock-vault'):shutil.copy(Path('bin/g9')/n,g.parent)
def pin(n):return hashlib.sha256((g.parent/n).read_bytes()).hexdigest()
def build(n,*args):
 subprocess.run(['go','build','-buildvcs=false','-trimpath','-o','../'+n,*args],cwd=g,check=True)
 (g.parent/n).chmod(0o755)
build('intentlock-trial','worker.go','plan.go','templates.go','refund.go','change.go','engine.go','common.go','policy.go')
flags=' '.join('-X main.'+k+'Pin='+pin('intentlock'+s) for k,s in [('worker','-trial'),('runner',''),('vault','-vault')])
build('intentlock-workflow','-ldflags',flags,'.')
# Keep study credentials and helpers outside the release.
s=Path('reconciliation/bankfixture.py').read_text().replace('bin/g9','bin/g10').replace('G9','G10').replace('history-reconcile-','history-workflow-').replace('intentlock-reconcile','intentlock-workflow')
s=s.replace("target='',refund=None","target='',refund=None,workflow=None").replace('dict(Settlement=',"""dict(Workflow=workflow or dict(Verifier='',Policy='',Subject='',Object='',Relation='',Version='',Payload=''),Settlement=""")
s=s.replace('missing=False','missing=False,hook=None,share=True').replace('Shareable=True','Shareable=share').replace("  if change:", "  if hook:hook(event,resource,digest,now)\n  if change:")
(g.parent/'fixture.py').write_text(s)

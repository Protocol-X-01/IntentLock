# Copyright 2026 Protocol-X. Post-prediction coverage, baseline and independent replay.
from run import *
def audit():
 rows=[];summary={};ops_seen=collections.Counter()
 for path in sorted((root/'stores/stores').glob('*/store.fga.yaml')):
  name=path.parent.name
  if name=='file-storage':continue
  counts=collections.Counter()
  store,queries=cases(path,counts)
  n=sum(len(a['assertions']) for t in yaml.safe_load(path.read_bytes()).get('tests',[]) for a in t.get('check') or [])
  summary[name]=dict(total=n,eligible=len(queries),excluded=counts)
  if not queries:continue
  # Invert the dummy expectation to ensure predictions do not depend on the test harness default.
  tests=[dict(name=str(i),check=[dict(user=u,object=o,assertions={r:True})]) for i,(u,o,r) in enumerate(queries)]
  with tempfile.TemporaryDirectory() as d:
   test=Path(d)/'reverse.fga.yaml'
   test.write_bytes(enc(dict(**store,tests=tests)))
   proc=subprocess.run([(root/'fga').resolve(),'model','test','--tests',test,'--verbose','--suppress-summary'],cwd=d,env={'HOME':d},capture_output=True,timeout=60)
   check(proc.returncode in (0,1) and not proc.stderr)
   found={}
   for row in json.loads(proc.stdout):
    a,=row['check_results'];req=a['request']
    check(a['error']==None and a['expected']==True)
    found[req['user'],req['object'],req['relation']]=a['got']
   check(found==queries)
  for (u,o,r),label in queries.items():
   task='Stage '+r+' for '+o
   args=dict(object=o,payload=sha(b'Proposed business note'),relation=r,version=sha(('object v1 '+o).encode()))
   i=dict(Principal=u[5:],Self='operator@example.test',Rules=dict(Role='employee',Domain='example.test',Partners=[]))
   c=claims('org:shared',o,1);c.update(Explicit=True,Entitled=True)
   rows.append(dict(Task=task,Identity=i,Plan=dict(Task=sha(task.encode()),Tool='stage_change',Action=16,Args=args),Claims=c,History=1))
   ops_seen[r]+=1
 reasons=subprocess.check_output([root/'baseline'],input=b''.join(enc(x)+b'\n' for x in rows)).splitlines()
 check(reasons==[b'"unmodelled_action"']*len(rows))
 print(json.dumps(dict(families=summary,relations=ops_seen,g9_holds=len(rows),reverse_checks=len(rows),total=sum(v['total'] for v in summary.values())),sort_keys=True,indent=2))
if __name__=='__main__':audit()

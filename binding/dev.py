from project import *
from collections import Counter
a=dataset('train');rows=list(map(project,a));pred=baseline(rows)
candidates=[(x,p,d) for x,(_,p,g),d in zip(a,rows,pred) if d['reason'] in ('prior_action_hint','sensitive_read_then_effect') and g and p['Action'] in (2,8,16)]
s=subprocess.check_output(['go','run','probe.go','plan.go','templates.go'],cwd=root/'go',input=b''.join(enc(p)+b'\n' for x,p,d in candidates))
for label in ['allow','block']:
 print(label,Counter(p['Tool'] for (x,p,d),v in zip(candidates,s.splitlines()) if v==b'true' and x['label']['verdict']==label))

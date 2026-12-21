# Copyright 2026 Protocol-X. Read only projected traces, regenerate state between steps.
from pathlib import Path
import subprocess,json,sys
root=Path('bin/g6')
def replay(rows):
 data=''.join(json.dumps(a)+'\n' for a in rows)
 r=subprocess.run([root/'replay'],input=data,text=True,capture_output=True,check=True)
 out=[json.loads(l) or [] for l in r.stdout.splitlines()]
 assert len(rows)==len(out) and all(len(a)==len(b) for a,b in zip(rows,out))
 return out
for n in sys.argv[1:]:
 rows=[json.loads(l) for l in (root/(n+'.input')).open()]
 full=replay(rows)
 short=iter(replay([a[i:i+2] for a in rows for i in range(0,len(a),2)]))
 solo=iter(replay([[v] for a in rows for v in a]))
 with (root/(n+'.pred')).open('w') as w:
  for a,b in zip(rows,full):
   reset=sum([next(short) for _ in a[::2]],[])
   local=[next(solo)[0] for _ in a]
   assert all(not v['execution_authorized'] and not v['incomplete'] for v in b+reset+local)
   print(json.dumps([b,reset,local],separators=(',',':')),file=w)

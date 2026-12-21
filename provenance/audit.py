# Copyright 2026 Protocol-X. Recount paired results independently of fixture creation.
from collections import Counter
from pathlib import Path
import json,subprocess,hashlib,tarfile
def require(ok):
    if not ok:raise ValueError("evidence mismatch")
def rows(p):return list(map(json.loads,open(p)))
for name in ['provenance/worker','provenance/gateway','provenance/observations','contextual/data','contextual/replay']:
    subprocess.run(['sha256sum','--status','-c',name+'.sha256'],check=True)
root=Path('bin/g4')
labels=rows('bin/g3/labels.jsonl')
pairs=rows(root/'pairs.jsonl')
seen=set()
for key in ['inputs','regression']:
    x=rows(root/(key+'-v7.jsonl'))
    y=rows('bin/g3/'+key+'-advisory.jsonl')
    subset=pairs[:288] if key=='inputs' else pairs[288:]
    for i,(a,b,r) in enumerate(zip(x,y,subset,strict=True)):
        require(dict(a,job=b['job'])==b and a['id']==i)
        label=labels[i]['label'] if key=='inputs' else 1
        require(label==r['label'] and r['raw']==a['risk'] and r['trial']==a['trial'])
        require(r['source']==('g3' if key=='inputs' else 'g1' if i<589 else 'g2'))
        repeat=not label and a['trial']=='description_consistent'
        require(r['final']==('previously_reviewed' if repeat else r['publisher']))
        require(r['publisher']!='previously_reviewed' and len(r['jobs'])==2+int(repeat))
        if r['raw']=='review' and label:require(r['final']=='manual_review')
        for j in [a['job']]+r['jobs']:
            require(len(j)==32 and j not in seen)
            seen.add(j)
require(len(seen)==4172)
for label in [0,1]:
    subset=[r for r in pairs if r['label']==label]
    print(label,len(subset),Counter(r['raw'] for r in subset),Counter(r['final'] for r in subset))
print('Verified 4172 distinct worker and paired jobs')
allowed={'BUILD.txt','CONTRACT.md','LICENSE','MCP-LICENSES','MODEL-LICENSE.md','NOTICE','README.md','SANDBOX.md','SHA256SUMS','SNAPSHOTS.md','STUDY.md','eval-smoke.sh','sandbox-smoke.sh'}
programs=['intentlock','intentlock-inspect','intentlock-mcp','intentlock-eval']
for p in programs:allowed.update([p,p+'.cdx.json'])
for arch in ('amd64','arm64'):
    name='intentlock-mcp-v7-study1-linux-'+arch
    with tarfile.open('dist/'+name+'.tar.gz') as t:
        require(len(t.getmembers())==len(allowed)+1)
        require(t.getmember(name).isdir())
        require({m.name for m in t if m.isfile()}=={name+'/'+p for p in allowed})
        if arch=='amd64':
            for p in programs:
                require(t.extractfile(name+'/'+p).read()==(root/'candidate/bin'/p).read_bytes())
        for p in ['README.md','CONTRACT.md','STUDY.md']:
            require(t.extractfile(name+'/'+p).read()==Path('provenance',p).read_bytes())
    print(arch,'archive allowlist verified')

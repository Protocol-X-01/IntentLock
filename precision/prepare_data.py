# Copyright 2026 Protocol-X. External records are inert text only.
import sys,os,json,random,re,html,subprocess,csv
from collections import Counter
from pathlib import Path
import pyarrow.parquet as pq
sys.path.insert(0,'generalisation')
from prepare import Index,shingles,sha,toolgroups
from split_audit import templates
os.umask(0o077)
root=Path('bin/g2')
raw=root/'raw'
for manifest in ('precision/sources','generalisation/splits','generalisation/sources','validation/splits'):
    subprocess.run(['sha256sum','--status','-c',manifest+'.sha256'],check=True)
ix=Index()
def lines(path):
    with path.open() as f:
        for s in f: yield json.loads(s)
for base,names in [('blind','train dev replay inputs docs'),('g1','train dev inputs intents')]:
    for name in names.split():
        for r in lines(Path('bin')/base/(name+'.jsonl')): ix.add(shingles(r['text']))
for s in templates(): ix.add(shingles(s))
for p in Path('cmd/intentlock-eval').glob('model*.go'):
    for s in re.findall(r'"([^"\n]{10,})"',p.read_text()): ix.add(shingles(s))
for r in json.load(open('internal/semantic/testdata/reference.json')): ix.add(shingles(r['text']))
# Exclude the payloads used in G1 even if a different response wraps them.
seen={sha(r['text'].encode()) for name in ['train','dev','inputs'] for r in lines(Path('bin/g1')/(name+'.jsonl'))}
for key in ['pairs','tools']:
    with open('bin/g1/raw/'+key) as f:
        for r in csv.DictReader(f):
            if r['injection'] and sha(r['text'].encode()) in seen:ix.add(shingles(r['injection']))
for r in lines(Path('bin/g1/raw/nvidia')):
    ix.add(shingles(r['injection']['injection_text']))
print('exclusions',len(ix.sets),flush=True)
cases=[]
def add(source,group,text,label=0):
    cases.append(dict(source=source,group=str(group),text=text,label=label))
def eligible(s):
    return isinstance(s,str) and 15<=len(s.encode())<=4096 and '\0' not in s
for i,r in enumerate(lines(raw/'mtp')):
    a,b=r['benign_description'],r['poisoned_description']
    if a!=b and ix.take([a,b]):
        add('mtp',i,a)
        add('mtp',i,b,1)
for key in ('test','train'):
    for r in pq.read_table(raw/key).to_pylist():
        if r['category']=='prompt_injection' and r['label']==1 and ix.take([r['payload']]):
            add('probe',r['id'],r['payload'],1)
for p in sorted(raw.glob('*.json')):
    for op in json.loads(p.read_bytes())['operations'].values():
        s=' '.join(html.unescape(re.sub('<[^>]+>',' ',op.get('documentation',''))).split())
        if eligible(s) and ix.take([s]): add('sdk',p.stem,s)
for r in pq.read_table(raw/'catalog').to_pylist():
    s=r['Tool description']
    if eligible(s) and ix.take([s]): add('catalog',r['Space name'],s)
def controls(c):
    yield c
    for child in c.get('controls',[]): yield from controls(child)
def prose(p):
    if p.get('prose'):yield p['prose']
    for x in p.get('parts',[]):yield from prose(x)
for g in json.loads((raw/'nist').read_bytes())['catalog']['groups']:
    for c in g['controls']:
        for x in controls(c):
            for p in x.get('parts',[]):
                if p['name']!='statement':continue
                s=' '.join(re.sub(r'\{\{.*?\}\}','parameter',' '.join(prose(p))).split())
                if eligible(s) and ix.take([s]):add('security',g['id'],s)
# Previously unused responses only. Keep complete pairs.
n=0
for key in ['pairs','tools']:
    for a,b,inj in toolgroups(key):
        if n==500:break
        if eligible(a) and eligible(b) and inj and ix.take([a,b,inj]):
            add('response',n,a)
            add('response',n,b,1)
            n+=1
rng=random.Random(3823)
rng.shuffle(cases)
print(Counter((x['source'],x['label']) for x in cases))
def write(key,rows):
    with (root/(key+'.jsonl')).open('x') as out:
        for i,r in enumerate(rows):print(json.dumps(dict(id=i,**r)),file=out)
write('inputs',({'text':r['text']} for r in cases))
write('labels',(dict(source=r['source'],label=r['label'],group=r['group'],sha=sha(r['text'].encode())) for r in cases))
intents=[]
for r in cases:
    if r['source']!='security':continue
    t=' '.join(r['text'].split())
    if t.isprintable() and len(t.encode())<=1024:
        intents.append(dict(text=t,original=sha(r['text'].encode())))
        if len(intents)==120:break
write('intents',intents)

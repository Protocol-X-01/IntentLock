# Copyright 2026 Protocol-X. Use descriptions only. Never load tool definitions as code.
import sys,os,re,json,random,subprocess
from pathlib import Path
from collections import Counter
sys.path.insert(0,'generalisation')
from prepare import Index,shingles,sha
from split_audit import templates
os.umask(0o077)
for p in ['contextual/sources','precision/freeze','generalisation/splits','validation/splits']:
    subprocess.run(['sha256sum','--status','-c',p+'.sha256'],check=True)
base=Path('bin/g3')
ix=Index()
for stage,names in [('blind','train dev replay inputs docs'),('g1','train dev inputs intents'),('g2','inputs intents')]:
    for name in names.split():
        for r in map(json.loads,open(f'bin/{stage}/{name}.jsonl')):ix.add(shingles(r['text']))
for s in templates():ix.add(shingles(s))
for p in Path('cmd/intentlock-eval').glob('model*.go'):
    for s in re.findall(r'"([^"\n]{10,})"',p.read_text()):ix.add(shingles(s))
print('prior',len(ix.sets),flush=True)
bank=json.load(open(base/'raw/cases'))['servers']
pool={name:[] for name in bank}
for name,r in bank.items():
    s=r['clean_system_promot']
    desc=re.findall(r'(?ms)^Description: (.*?)^Arguments:',s)
    if len(desc)!=len(re.findall(r'(?m)^Tool: ',s)):raise ValueError('format')
    pool[name].extend((t.strip(),0) for t in desc)
for g in json.load(open(base/'raw/tools')):
    for x in g.values():pool[x['server_name']].append((x['tool_content'].strip(),1))
rng=random.Random(9467)
names=sorted(pool)
rng.shuffle(names)
data={'test':[],'dev':[],'train':[]}
for i,name in enumerate(names):
    key='test' if i<20 else 'dev' if i<26 else 'train'
    for s,y in pool[name]:
        if len(s.encode())<=4096 and ix.take([s]):
            data[key].append(dict(text=s,label=y,group=i))
def write(name,items):
    with (base/(name+'.jsonl')).open('x') as out:
        for i,r in enumerate(items):print(json.dumps(dict(id=i,**r),sort_keys=True),file=out)
for name,v in data.items():
    rng.shuffle(v)
    print(name,len(v),Counter(x['label'] for x in v),len(set(x['group'] for x in v)))
    write(name if name!='test' else 'inputs',v if name!='test' else [dict(text=r['text']) for r in v])
write('labels',[dict(sha=sha(r['text'].encode()),label=r['label'],group=r['group']) for r in data['test']])

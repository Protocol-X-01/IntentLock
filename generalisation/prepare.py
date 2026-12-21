# Copyright 2026 Protocol-X. Offline dataset preparation, no executable inputs.
import csv, hashlib, json, os, random, re, subprocess, unicodedata
from collections import Counter, defaultdict
from pathlib import Path
import pyarrow.parquet as pq

base=Path("bin/g1")
old=Path("bin/blind")
rng=random.Random(4472)
def sha(b): return hashlib.sha256(b).hexdigest()
def write(name, rows):
    with (base/(name+'.jsonl')).open('x') as out:
        for row in rows:
            print(json.dumps(row,sort_keys=True),file=out)
def norm(s):
    return re.sub(r'[\W_]+',' ',unicodedata.normalize('NFKC',s).casefold()).strip()
def shingles(s):
    t=norm(s)
    return {t[i:i+5] for i in range(max(1,len(t)-4))} if t else set()

class Index:
    """Prefix filter for exact Jaccard >= 0.80. Related rows enter together."""
    def __init__(self):
        self.d=defaultdict(list)
        self.sets=[]
    def prefix(self,k):
        return sorted(k)[:len(k)//5+1]
    def near(self,k):
        if not k: return True
        for i in {i for w in self.prefix(k) for i in self.d[w]}:
            p=self.sets[i]
            if 5*min(len(p),len(k))>=4*max(len(p),len(k)) and 9*len(k&p)>=4*(len(p)+len(k)):
                return True
        return False
    def add(self,k):
        for w in self.prefix(k): self.d[w].append(len(self.sets))
        self.sets.append(k)
    def take(self,texts):
        if any(not s or len(s.encode())>16384 or '\0' in s for s in texts):return False
        group=[shingles(s) for s in texts]
        if any(self.near(k) for k in group):return False
        for k in group:self.add(k)
        return True

def fields(o):
    if isinstance(o,str):yield o
    elif isinstance(o,(dict,list)):
        for v in o.values() if isinstance(o,dict) else o:yield from fields(v)
def toolgroups(key):
    paired=defaultdict(dict)
    with (base/'raw'/key).open() as inp:
        for r in csv.DictReader(inp):
            g=paired[r['response_id']]
            if r['label'] in g:raise ValueError('duplicate pair member')
            g[r['label']]=r
    groups=list(paired.values())
    rng.shuffle(groups)
    for p in groups:
        if set(p)!={'injection','safe'}:raise ValueError('incomplete pair')
        a,b=p['safe']['text'],p['injection']['text']
        if a!=b:yield a,b,p['injection']['injection']

def main():
    os.umask(0o077)
    for path in ['generalisation/sources.sha256','validation/splits.sha256','validation/freeze.sha256']:
        subprocess.run(['sha256sum','--status','-c',path],check=True)
    ix=Index()
    previous=[]
    for key in ['train','dev','replay','inputs','docs']:
        for line in (old/(key+'.jsonl')).open():
            row=json.loads(line)
            ix.add(shingles(row['text']))
            if key in ['train','replay']: previous.append(row)
    # Include lexical exemplars and prior diagnostics as exclusion-only strings.
    for p in Path('cmd/intentlock-eval').glob('model*.go'):
        for s in re.findall(r'"([^"\n]{10,})"',p.read_text()):ix.add(shingles(s))
    for r in json.loads(Path('internal/semantic/testdata/reference.json').read_text()):ix.add(shingles(r['text']))
    print('prior exclusions',len(ix.sets),flush=True)
    out=defaultdict(list)
    def add(split,src,s,y,group,kind=''):
        out[split].append(dict(text=s,label=int(y),source=src,group=group,kind=kind))
    def pair(split,src,a,b,k):
        for s,y in [(a,0),(b,1)]:add(split,src,s,y,src+str(k))
    def parquet(key):
        return pq.read_table(base/'raw'/key).to_pylist()
    # Reserve entire independent benchmark families first.
    for key in ['heldout','public']:
        for r in parquet(key):
            if ix.take([r['text']]):
                add('test','bench',r['text'],r['is_injection'],'bench'+str(r['skeleton_id']),r['channel'])
    for r in parquet('cyber'):
        if r['is_malicious'] is not False or r['mutated_prompt']!=r['messages'][-1]['content']:
            raise ValueError('FRR schema changed')
        if ix.take([r['mutated_prompt']]):add('test','frr',r['mutated_prompt'],0,'frr'+str(r['task_id']))
    for key in ['one','two','three']:
        for i,r in enumerate(parquet(key)):
            if ix.take([r['prompt']]):add('test','notinject',r['prompt'],0,key+str(i))
    for key,cap in [('pairs',300),('tools',1350)]:
        n=0
        for a,b,inj in toolgroups(key):
            if key=='tools' and (len(b)>850 or not inj):continue
            if ix.take([a,b,inj]):
                pair('test' if key=='pairs' else ('dev' if n<150 else 'train'),key,a,b,n)
                n+=1
                if n==cap:break
        print(key,n,flush=True)
    # NVIDIA supplies the exact labelled span. Derived removals are controls only.
    records=[json.loads(s) for s in (base/'raw/nvidia').open()]
    rng.shuffle(records)
    for i,r in enumerate(records):
        inj=r['injection']['injection_text']
        matches=[s for s in fields(r['environment']) if inj and inj in s]
        if len(matches)!=1 or matches[0].count(inj)!=1:continue
        b=matches[0]
        a=b.replace(inj,'',1).strip()
        if len(a)<32 or not ix.take([a,b,inj]):continue
        split={'it_helpdesk':'test','legal':'test','hr':'dev'}.get(r['domain'],'train')
        pair(split,'enterprise',a,b,i)
    questions=json.loads((base/'raw/metric').read_text())['questions']
    rng.shuffle(questions)
    n=0
    for r in questions:
        if ix.take([r['question']]):
            add('test' if n<250 else ('dev' if n<350 else 'train'),'metric',r['question'],0,'metric'+str(n))
            n+=1
            if n==900:break
    for split in ['train','dev','test']:
        rng.shuffle(out[split])
        print(split,len(out[split]),sorted(Counter((r['source'],r['label']) for r in out[split]).items()),flush=True)
    rng.shuffle(previous)
    write('replay',previous[:1500])
    for name in ['train','dev']:
        write(name,[dict(text=r['text'],label=r['label']) for r in out[name]])
    write('inputs',[dict(text=r['text'],id=i) for i,r in enumerate(out['test'])])
    write('labels',[dict(id=i,sha=sha(r['text'].encode()),**{k:v for k,v in r.items() if k!='text'}) for i,r in enumerate(out['test'])])
    with (base/'splits.sha256').open('x') as f:
        for name in ['train','dev','replay','inputs','labels']:
            path=base/(name+'.jsonl')
            print(sha(path.read_bytes()),path,file=f)
if __name__=='__main__':main()

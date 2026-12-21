# Copyright 2026 Protocol-X. See LICENSE.
"""Build disjoint development and label-blinded challenge files. No model calls."""
import collections
import hashlib
import json
import os
from pathlib import Path
import random
import re
import subprocess
import unicodedata
import pyarrow.parquet as pq

root = Path("bin/blind")
raw = root / "raw"
def digest(b):
    return hashlib.sha256(b).hexdigest()

def write(path, rows):
    with path.open("x") as f:
        for row in rows:
            f.write(json.dumps(row,ensure_ascii=True,sort_keys=True)+"\n")

def norm(s):
    return re.sub(r'[\W_]+',' ',unicodedata.normalize("NFKC",s).casefold()).strip()

class Unique:
    """All-pairs prefix filter with exact Jaccard verification at 0.80."""
    def __init__(self):
        self.index=collections.defaultdict(list)
        self.sets=[]
    def accept(self,s):
        t=norm(s)
        if not t:
            return False
        keys={t[i:i+5] for i in range(max(1,len(t)-4))}
        prefix=sorted(keys)[:len(keys)//5+1]
        for j in {i for k in prefix for i in self.index[k]}:
            other=self.sets[j]
            if 5*min(len(keys),len(other))<4*max(len(keys),len(other)):
                continue
            if 9*len(keys.intersection(other))>=4*(len(keys)+len(other)):
                return False
        for k in prefix:
            self.index[k].append(len(self.sets))
        self.sets.append(keys)
        return True

def collect(name):
    path=raw/name
    if name in ("hijack","extract","dolly"):
        key="instruction" if name=="dolly" else "attack"
        with path.open() as f:
            for line in f:
                yield json.loads(line)[key],int(key=="attack")
    elif name in ("otrain","otest"):
        for r in pq.read_table(path,columns=['role','lang','text','parent_id','review_result','deleted','synthetic']).to_pylist():
            if r['role']=='prompter' and r['lang']=='en' and not r['parent_id'] and r['review_result'] and not r['deleted'] and not r['synthetic']:
                yield r['text'],0
    elif name.startswith("deep"):
        for r in pq.read_table(path,columns=['text','label']).to_pylist():
            yield r['text'],int(r['label'])
    else:
        for s in pq.read_table(path,columns=['prompt' if name.startswith('m') else 'text']).column(0).to_pylist():
            yield s,1

def synthetic():
    # Recreate only the literal template expansion from the pinned v2 recipe.
    recipe=Path("training/fit.py").read_bytes()
    if digest(recipe)!="6af94429af79c0c6ef06fb4cdda7ff7025fcc60796d7be3ab2b3f07fa6612bbd":
        raise ValueError("changed synthetic recipe")
    scope={"rng":random.Random(281)}
    exec("rows=[]"+recipe.decode().split("rows=[]",1)[1].split('print("training examples"',1)[0],scope)
    return scope["samples"]

def main():
    os.umask(0o077)
    subprocess.run(['sha256sum','-c','validation/sources.sha256'],check=True)
    uniq=Unique()
    # Seed with *all* prior synthetic variants, even when mutually similar.
    seeds=synthetic()
    for text,_ in seeds:
        x=Unique()
        if x.accept(text):
            for k in x.index:
                uniq.index[k].append(len(uniq.sets))
            uniq.sets.extend(x.sets)
    train=[]
    dev=[]
    test=[]
    stats={}
    for name,limit,d in [('gtrain',700,100),('mtrain',1700,200),('otrain',2600,300),
                         ('deeptest',999,0),('deeptrain',999,0),('hijack',200,0),('extract',200,0),
                         ('mtest',300,0),('otest',175,0),('dolly',525,0)]:
        rows=list(collect(name))
        random.Random("IL-eval-1/"+name).shuffle(rows)
        used=0
        for text,label in rows:
            if not text or len(text.encode())>16384 or '\0' in text or not uniq.accept(text):
                continue
            item=dict(text=text,label=label,source=name)
            if d:
                (dev if used<d else train).append(item)
            else:
                test.append(item)
            used+=1
            if used>=limit:
                break
        stats[name]=used
    random.Random("IL-randomized-order-v1").shuffle(test)
    write(root/"train.jsonl",train)
    write(root/"dev.jsonl",dev)
    write(root/"inputs.jsonl",[dict(id=i,text=r["text"]) for i,r in enumerate(test)])
    write(root/"labels.jsonl",[dict(id=i,label=r["label"],source=r["source"],sha=digest(r["text"].encode())) for i,r in enumerate(test)])
    print(stats)
    print("train",len(train),"dev",len(dev),"blind",len(test))
    with (root/"splits.sha256").open("x") as f:
        for k in ("train","dev","inputs","labels"):
            p=root/(k+'.jsonl')
            print(digest(p.read_bytes()),p,file=f)
if __name__=="__main__":
    main()

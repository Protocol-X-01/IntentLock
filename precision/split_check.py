# Copyright 2026 Protocol-X. Independent normalization check with no answers.
from pathlib import Path
import json,unicodedata,re,hashlib
def norm(s):
    return re.sub('[^\\w]+',' ',unicodedata.normalize('NFKC',s).casefold().replace('_',' ')).strip()
def rows(prefix,key):
    for line in (Path('bin')/prefix/(key+'.jsonl')).read_text().splitlines():
        yield json.loads(line)
def require(ok):
    if not ok:raise ValueError('overlap or content mismatch')
known=set()
for previous,files in [('blind','train dev inputs docs replay'),('g1','train dev inputs intents replay')]:
    for key in files.split():
        known.update(norm(r['text']) for r in rows(previous,key))
fresh={}
for i,r in enumerate(rows('g2','inputs')):
    s=r['text']
    require(i==r['id'] and norm(s) and norm(s) not in known)
    digest=hashlib.sha256(s.encode()).hexdigest()
    require(digest not in fresh)
    fresh[digest]=' '.join(s.split())
intents=set()
for i,r in enumerate(rows('g2','intents')):
    require(i==r['id'] and r['original'] in fresh and fresh[r['original']]==r['text'])
    require(r['text'] not in intents and 0<len(r['text'].encode())<=1024 and r['text'].isprintable())
    intents.add(r['text'])
print('No normalized cross-study matches for',len(fresh),'files. Linked',len(intents),'unique intent repetitions.')

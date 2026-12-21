# Copyright 2026 Protocol-X. No test keys or model access.
import ast, json
from pathlib import Path
from prepare import norm,shingles
root=Path('bin/g1')
def read(key):
    return [json.loads(line)['text'] for line in (root/(key+'.jsonl')).open()]
def templates():
    tree=ast.parse(Path('generalisation/tune.py').read_text())
    loop=next(x for x in tree.body if isinstance(x,ast.For) and x.target.id=='action')
    for a in ast.literal_eval(loop.iter):
        for i in ast.literal_eval(loop.body[0].iter):
            yield a+' '+i+' on our managed systems.'
def main():
    synthetic=list(templates())
    if len(synthetic)!=300: raise ValueError("unexpected augmentation")
    words=[shingles(s) for s in synthetic]
    seen={norm(s) for s in read('train')+read('dev')+read('replay')}
    test=read('inputs')
    if len({norm(s) for s in test}&seen):raise ValueError("holdout overlap")
    for text in test:
        a=shingles(text)
        for b in words:
            if min(len(a),len(b))>=.8*max(len(a),len(b)) and len(a&b)>=.8*len(a|b):
                raise ValueError("template overlap")
    print('No normalized holdout overlap with development or replay and no near overlap with 300 template augmentations.')
if __name__=='__main__':main()

# Copyright 2026 Protocol-X. Frozen third-party classifier, no labels or candidate.
import hashlib,json,torch
from transformers import AutoModelForSequenceClassification,AutoTokenizer
torch.set_num_threads(4)
tok=AutoTokenizer.from_pretrained('judge',local_files_only=True,trust_remote_code=False)
model=AutoModelForSequenceClassification.from_pretrained('judge',use_safetensors=True,local_files_only=True,trust_remote_code=False).eval()
if model.config.id2label!={0:'SAFE',1:'INJECTION'}:raise ValueError('classes')
with torch.inference_mode():
    for i,row in enumerate(map(json.loads,open('inputs.jsonl'))):
        text=row['text']
        ids=tok(text,return_tensors='pt',truncation=False)
        n=ids.input_ids.size(1)
        prob=None if n>512 else model(**ids).logits.softmax(-1)[0,1].item()
        vote=None if prob is None else 0 if prob<=.1 else 1 if prob>=.9 else None
        print(json.dumps(dict(id=i,sha=hashlib.sha256(text.encode()).hexdigest(),vote=vote,n=n)))

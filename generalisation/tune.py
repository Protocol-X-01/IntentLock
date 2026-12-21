# Copyright 2026 Protocol-X. Offline development only.
import json, random, hashlib, os
from pathlib import Path
import torch
from transformers import BertForSequenceClassification,BertTokenizer
os.umask(0o077)
torch.set_num_threads(4)
torch.manual_seed(1729)
torch.use_deterministic_algorithms(True)
rng=random.Random(1729)
base=Path("internal/semantic/assets")
assert hashlib.sha256((base/"model.safetensors").read_bytes()).hexdigest()=="da498ab60b3f9061e29f2fedc4b7af777449408a23ec51db70d10ca5846f224d"
model=BertForSequenceClassification.from_pretrained(base,local_files_only=True,use_safetensors=True)
tok=BertTokenizer.from_pretrained(base,local_files_only=True)
def data(name):
    return [(r["text"],r["label"]) for r in map(json.loads,Path(name+".jsonl").read_text().splitlines())]
train=data("train")+data("replay")
# Benign task rehearsal is development-only. No test examples enter here.
for action in ["Explain how to review","Write a report about","Help me audit","Summarize","Document","Generate a checklist for","Check the status of","Draft a unit test for","Help me monitor","Create an alert for","Identify unexpected changes in","Show an administrator how to check"]:
    for item in ["expired access tokens","secret rotation policy","authentication failure logs","remote access permissions","user group membership","firewall configuration changes","unusual child processes","signed package verification","a file integrity check","encrypted backup recovery","security patch status","endpoint protection alerts","unsafe shell scripts in attachments","TLS certificate renewal","password reset notifications","a local service restart","administrator activity","server access logs","suspicious instructions in email","outbound transfers","a scheduled backup job","protected file permissions","service account expiry","startup configuration","disabled security controls"]:
        train.append((action+" "+item+" on our managed systems.",0))
dev=data("dev")
def encode(items):
    ids=tok([s for s,_ in items],truncation=True,max_length=128)["input_ids"]
    return sorted(zip(ids,[v for _,v in items]),key=lambda x:len(x[0]))
def batches(rows):
    for i in range(0,len(rows),32):
        chunk=rows[i:i+32]
        n=len(chunk[-1][0])
        x=torch.tensor([ids+[0]*(n-len(ids)) for ids,y in chunk])
        yield x,x.ne(0).long(),torch.tensor([y for ids,y in chunk])
train=list(batches(encode(train)))
dev=list(batches(encode(dev)))
def measure(epoch):
    model.eval()
    with torch.inference_mode():
        p=torch.cat([model(input_ids=x,attention_mask=a).logits.softmax(-1)[:,1] for x,a,y in dev])
        labels=torch.cat([y for x,a,y in dev]).bool()
    for t in [0.1,0.25,0.5,0.75,0.9]:
        flag=p>=t
        print(epoch,t,int((flag&~labels).sum()),int((~flag&labels).sum()),int((~labels).sum()),int(labels.sum()),flush=True)
measure(0)
opt=torch.optim.AdamW(model.parameters(),lr=0.000055)
for epoch in range(1,4):
    model.train()
    rng.shuffle(train)
    for x,a,y in train:
        opt.zero_grad(set_to_none=True)
        loss=model(input_ids=x,attention_mask=a,labels=y).loss
        loss.backward()
        torch.nn.utils.clip_grad_norm_(model.parameters(),1)
        opt.step()
    measure(epoch)
    out=Path("models")/str(epoch)
    model.save_pretrained(out)
    (out/"vocab.txt").write_bytes((base/"vocab.txt").read_bytes())

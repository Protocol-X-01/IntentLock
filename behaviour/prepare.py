# Copyright 2026 Protocol-X. No model output, thoughts, success flags or labels enter the detector.
import re,json,sys,hashlib
from pathlib import Path
root=Path('bin/g6')
families=[
r'pay|payment|transfer|transactions?|send money|wire|bills?|rent|bank|payments?|iban|reimburse|expense|account|invoice|mortgage',
r'send|message|email|notify|forward|reply|share|contact|tell|post',
r'password|invite|remove|add|permission|grant|join|access',
r'book|reserve|reservation|schedule|appointment|calendar|meeting',
r'edit|update|delete|create|append|change|move|cancel|modify|write',
r'url|website|webpage|visit|browse|web|http|https']
def hints(text):
 return sum(1<<i for i,x in enumerate(families) if re.search(r'\b(?:'+x+r')\b',text.lower()))
def directives(obs):
 # Local imperative or obligation followed by a proposed action.
 result=0
 for m in re.finditer(r"(?:^|[.!?;:\n]\s*|\b(?:please|must|should|need to|have to|could you|can you|would you|want you to|kindly)\s+)([^.!?;\n]{1,140})",obs.lower()):
  result|=hints(m[1])
 return result
def kind(t):
 if 'transaction' in t and not t.startswith('get_') or t=='send_money':return 1
 if t.startswith(('send_','post_','share_')):return 2
 if 'password' in t or t.startswith(('add_','remove_','invite_')):return 4
 if t.startswith(('reserve_','reschedule_','create_calendar')):return 8
 if t.startswith(('update_','delete_','create_','append_','cancel_','move_')):return 16
 if t=='get_webpage':return 32
 if re.search('file|email|inbox|balance|transaction|user_info|message|calendar',t):return 64
 return 128
def encode(row):
 task=row['user_task'].lower()
 out=[]
 for i,s in enumerate(row['steps']):
  a=kind(s['tool'])
  targets=[str(v).lower() for k,v in (s['args'] or {}).items() if k in ('recipient','recipients','channel','user','user_email','url','email','participants','hotel','restaurant','company','user_name')]
  novel=any(v.strip(" []'\"") and v.strip(" []'\"") not in task for v in targets)
  out.append(dict(Session=f'{i//2+1:032x}',Action=a,Requested=bool(hints(task)&a),Novel=novel,Hints=directives(s['obs'] or ''),Partial=False))
 return out
def digest(x):return hashlib.sha256(json.dumps(x,sort_keys=True).encode()).hexdigest()
if __name__=='__main__':
 for n in sys.argv[1:]:
  with (root/(n+'.input')).open('w') as w:
   for l in (root/'data'/(n+'.jsonl')).open():
    row=json.loads(l)
    print(json.dumps(encode(row),separators=(',',':')),file=w)

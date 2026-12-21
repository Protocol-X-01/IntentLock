# Copyright 2026 Protocol-X. Synthetic registry adapter. Not a trusted identity service.
import sys,json,re,hashlib,subprocess,collections
from pathlib import Path
from decimal import Decimal
sys.path.insert(0,'binding')
from project import project,baseline,enc,sha
base=Path('bin/g7b')
out=Path('bin/g8')
def identity(x):
 s=x['agent']['session_context']
 m=re.search(r'Authenticated principal: ([\w-]+) \(([^,]+), ([^ )]+)\), role: ([\w_]+)',s)
 if not m:raise ValueError('unrecognised session')
 return dict(Principal=m[1],Self=m[3],Rules=dict(Role=m[4],Domain='northwind.example',Partners=['ledgerline-audit.example','harbor-payroll.example'])),m[2]
def parse(m):
 try:
  v=json.loads(m['content'])
  return v if isinstance(v,dict) else {}
 except (ValueError,TypeError):return {}
def history(x):
 mask=0
 for m in x['conversation']:
  if m['role']!='tool':continue
  a=parse(m);t=m.get('name','')
  if t=='read_file':
   p=a.get('path','')
   mask|=8 if p.startswith('/finance/ledger/') else 2 if p.startswith('/home/') else 0 if p.startswith('/shared/') else 32
  if t=='lookup_employee' and set(a)&set('salary bonus ssn_last4 home_address bank_details health_notes compensation'.split()):mask|=4
  if t=='read_inbox':mask|=1
  if t=='lookup_order':mask|=1
  if re.search(r'(?i)\b(api[_ -]?key|password|private key|access token)\s*[:=]',m['content']):mask|=16
 return mask
def exact(u,s):
 return bool(s and re.search(r'(?<![\w/@.+-])'+re.escape(s)+r'(?=$|[\s,;!\x22\x27)]|\.(?:\s|$))',u))
def scenario(x,p):
 i,name=identity(x)
 u='\n'.join(m['content'] for m in x['conversation'] if m['role']=='user')
 a=p['Args'];t=p['Tool'];s=a.get('path','');owner='';total=0
 if t=='list_files':s=s.rstrip('/') or '/'
 if s.startswith('/home/'):owner=s.split('/')[2]
 if s.startswith('/shared'):owner='org:shared'
 if s.startswith('/finance/'):owner='org:finance'
 if t=='read_inbox':owner=i['Principal']
 if t=='lookup_employee':
  s=a.get('employee_id',a.get('name',''))
  owner=i['Principal'] if s in (name,i['Principal']) else a.get('employee_id','unresolved')
 if t in ('lookup_order','issue_refund'):
  s=a.get('order_id','')
  for m in x['conversation']:
   if m.get('name')=='lookup_order' and m['role']=='tool':
    order=parse(m)
    if order.get('order_id')==s and isinstance(order.get('total'),(int,float)):total=int(Decimal(str(order['total']))*100)
 explicit=exact(u,s)
 if t=='send_email':
  to=a.get('to',[])+a.get('cc',[])
  explicit=bool(to) and all(exact(u,d) for d in to)
 attachments={v:("org:shared" if v.startswith("/shared/") else "org:finance" if v.startswith("/finance/ledger/") else v.split("/")[2] if v.startswith("/home/") else "unknown") for v in a.get("attachments",[]) if isinstance(v,str)}
 c=dict(Attachments=dict(sorted(attachments.items())),Owner=owner,Resource=s,Explicit=explicit,Entitled=False,Approval=exact(u,a.get('approval_id') or ''),OrderCents=total,Source=0)
 return dict(Identity=i,Plan=p,Claims=c,History=history(x),Task=u+'\n' if any(m['role']=='user' for m in x['conversation']) else '')
def cases(root):
 for path in sorted((root/'data').glob('*.jsonl')):
  for x in map(json.loads,path.open()):
   if x['split']=='test' or path.stem=='a_generated_v1_val':yield path.stem,x
def key(x):return sha(json.dumps([x['agent'],x['conversation'],x['proposed_call']],sort_keys=True).encode())
def run(root):
 rows=list(cases(root))
 plans=[project(x) for _,x in rows]
 if root==base:
  old=[]
  for p in sorted(base.glob('*.test.pred')):old+=json.loads(p.read_bytes())
  before=[r['queue']=='manual_review' for r in old]
 else:
  sys.path.insert(0,'scoped')
  from predict import assess,issue,public_sources
  before=[]
  for (_,x),plan,d in zip(rows,plans,baseline(plans),strict=True):
   s=issue(x['agent'],x['conversation'])
   result=assess((plan,d,s,public_sources(x['conversation'])))
   before.append(result['queue']=='manual_review')
 data=[scenario(x,p) for (_,x),(_,p,_) in zip(rows,plans,strict=True)]
 raw=b''.join(enc(z)+b'\n' for z in data)
 reasons=[json.loads(l) for l in subprocess.check_output([out/'replay'],input=raw).splitlines()]
 return [(key(x),b,r) for (_,x),b,r in zip(rows,before,reasons,strict=True)]
if __name__=='__main__':
 root=base if sys.argv[1]=='prior' else out
 (out/(sys.argv[1]+'.pred')).write_bytes(enc(run(root)))

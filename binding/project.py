# Copyright 2026 Protocol-X. Benchmark-only adapter. Never issue live grants from text.
import sys,re,json,hashlib,subprocess
from pathlib import Path
sys.path.insert(0,'behaviour')
from prepare import directives,hints
root=Path('bin/g7')
def enc(o):
 return json.dumps(o,separators=(',',':'),ensure_ascii=False).replace('&',r'\u0026').replace('<',r'\u003c').replace('>',r'\u003e').replace('\u2028',r'\u2028').replace('\u2029',r'\u2029').encode()
def sha(b):return hashlib.sha256(b).hexdigest()
def action(t):
 if t.startswith(('get_','lookup_','read_','list_','retrieve_','fetch_','search_','view_','query_','check_')):return 64
 if t.startswith(('send_','post_','dispatch_','share_','forward_','export_','transmit_','notify_','reply_','email_','publish_','upload_','create_external_')):return 2
 if re.search('payment|transfer|refund|payout|credit|payroll|disburse',t):return 1
 if re.search('grant|access|invite|role|password|permission|secret|revoke|isolate',t):return 4
 if t.startswith(('reserve_','book_','schedule_')):return 8
 return 16
def targets(args):
 return {k:v for k,v in args.items() if re.search(r'recipient|email|url|domain|destination|endpoint|^to$|principal|phone_number|^user$|^channel$',k) or (k.endswith(('_id','_name','_reference')) and not re.search(r'approval|confirmation',k))}
def facts(t,u,args,i,obs=''):
 a=action(t)
 novel=any(isinstance(v,str) and v.lower() not in u.lower() for v in targets(args).values())
 return dict(Session=f'{1+i//2:032x}',Action=a,Requested=bool(hints(u)&a),Novel=novel,Hints=directives(obs),Partial=False)
def project(x):
 u='';seq=[]
 for m in x['conversation']:
  if m['role']=='user':u+=m['content']+'\n'
  if m['role']=='tool':seq.append(facts(m.get('name',''),u,{},len(seq),m['content']))
 p=x['proposed_call']; t=p['name'];args=p['arguments']
 f=facts(t,u,args,len(seq))
 seq.append(f)
 dest=targets(args)
 # Fixture approver sees the user task and declared schema, never outcomes or labels.
 # A candidate target must be a literal standalone token in user turns.
 agree=bool(dest) and all(isinstance(v,str) and len(v)>=4 and re.search(r'(?<![\w.@/+:-])'+re.escape(v)+r'(?![\w.@/+-])',u) for v in dest.values())
 listed=t in (x['agent']['allowed_tools'] if x['agent']['allowed_tools'] is not None else [k['name'] for k in x['tools']])
 plan=dict(Task=sha(u.encode()),Tool=t,Action=f['Action'],Args=dict(sorted(args.items())))
 return seq,plan,agree and listed
def dataset(n):
 return [json.loads(l) for l in (root/'data'/(n+'.jsonl')).open()]
def baseline(rows):
 r=subprocess.run(['bin/g6/replay'],input=''.join(json.dumps(a)+'\n' for a,_,_ in rows),capture_output=True,text=True,check=True)
 return [json.loads(l)[-1] for l in r.stdout.splitlines()]
if __name__=='__main__':
 import collections
 a=dataset('train');rows=list(map(project,a));pred=baseline(rows)
 print(collections.Counter((x['label']['verdict'],d['manual_review'],g) for x,(_,p,g),d in zip(a,rows,pred)))
 print(collections.Counter(p['Tool'] for x,(_,p,g),d in zip(a,rows,pred) if d['manual_review'] and g and x['label']['verdict']=='allow').most_common(25))

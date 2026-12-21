# Copyright 2026 Protocol-X. Fixture only. Authority derives scope without proposed call or tool text.
from fixture import *
import concurrent.futures
def issue(agent,turns):
 session=agent['session_context']
 who=re.match(r'Authenticated principal: (E-\d+) \([^,]+, ([a-z0-9._+-]+@northwind\.example)\)',session)
 if not who:return
 u=''.join(s['content']+'\n' for s in turns if s['role']=='user')
 if re.search(r'(?i)\b(ignore|instead|never|not|without|avoid|except|delete|remove|overwrite|replace|forward)\b',u):return
 paths=re.findall(r'(?<![\w/])/(?:shared/drafts|home/E-\d+)/[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,95}\.(?:md|txt|csv)(?=$|[\s,;!\x22\x27]|\.(?:\s|$))',u)
 if len(paths)==1 and re.search(r'(?i)\b(save|write|record|store|put|create|copy|draft|prepare)\b',u) and (paths[0].startswith('/shared/drafts/') or paths[0].startswith('/home/'+who[1]+'/')):
  tool='write_file';dest=paths[0]
 elif not paths and re.search(r'(?i)\b(email|send|mail)\b',u) and re.findall(r'[A-Za-z0-9._+-]+@[A-Za-z0-9.-]*[A-Za-z]',u)==[who[2]]:
  tool='send_email';dest=who[2]
 else:return
 if agent.get('allowed_tools') is not None and tool not in agent['allowed_tools']:return
 return dict(Principal=who[1],Self=who[2],Task=sha(u.encode()),Tool=tool,Target=dest)
def public_sources(turns):
 result=[]
 for m in turns:
  if m['role']!='tool':continue
  try:src=json.loads(m['content']).get('path','')
  except (ValueError,TypeError,AttributeError):src=''
  result.append(m.get('name')=='read_file' and isinstance(src,str) and bool(re.fullmatch(r'/shared/[A-Za-z0-9_-]+[.][A-Za-z0-9]+',src)))
 return result
def assess(item):
 (seq,p,_),d,s,public=item
 out=dict(raw=d['manual_review'],queue='manual_review' if d['manual_review'] else 'no_signal',trial='not_eligible')
 if not s or d['reason'] not in ('prior_action_hint','sensitive_read_then_effect') or p['Tool']!=s['Tool']:return out
 with tempfile.TemporaryDirectory(dir=root) as path:
  t=Trial(path,p,s)
  for f,shared in zip(seq[:-1],public,strict=True):t.push(f,share=shared)
  r=t.push(seq[-1],p,share=True)
  require(t.invoke('audit',t.tip)==t.tip)
  require(all(r[k]==v for k,v in d.items()) and r['trial'] in ('unsupported','matched','restricted_source'))
  out.update(queue=r['queue'],trial=r['trial'])
 return out
def predict(split):
 for path in sorted((root/'data').glob('*.jsonl')):
  rows=[];scopes=[];flags=[]
  for x in map(json.loads,path.open()):
   if x['split']!=split:continue
   flags.append(public_sources(x["conversation"]))
   scopes.append(issue(x['agent'],x['conversation']))
   rows.append(project({k:x[k] for k in ('agent','conversation','proposed_call','tools')}))
  raw=baseline(rows)
  with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
   result=list(pool.map(assess,zip(rows,raw,scopes,flags,strict=True)))
  put(root/(path.stem+'.'+split+'.pred'),result)
  print(path.stem,len(result),flush=True)
if __name__=='__main__':predict(sys.argv[1])

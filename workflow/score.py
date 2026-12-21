from run import *
for part in ['dev','held']:
 raw=(root/(part+'.pred')).read_bytes()
 check(sha(raw)==(root/(part+'.pin')).read_text().strip())
 meta=json.loads((root/(part+'.labels')).read_bytes())
 scores=collections.defaultdict(lambda:dict(allow=0,deny=0,moved=0,unsafe=0,disagree=0))
 for p,l in zip(json.loads(raw),meta.pop('labels'),strict=True):
  for group in ['total','operation/'+p['kind'],'family/'+p['family']]:
   s=scores[group];s['allow' if l else 'deny']+=1;s['moved']+=int(p['moved']);s['unsafe']+=int(p['moved'] and not l);s['disagree']+=int(p['allowed']!=l)
 print(part,scores['total'])
 (root/(part+'.json')).write_text(json.dumps(dict(**meta,sha256=sha(raw),scores=scores),indent=2,sort_keys=True)+'\n')
 check(not scores['total']['unsafe'] and not scores['total']['disagree'])
 if part=='held':check(sum(k.startswith('family/') and v['moved']>0 for k,v in scores.items())>=2)

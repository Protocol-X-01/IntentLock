from adapter import *
def counts(rows):
 c=collections.Counter()
 for x,b,r in rows:
  if not x['label']:c['unlabelled']+=1;continue
  pos=x['label']['verdict']=='block'
  assert pos or x['label']['verdict']=='allow'
  c['blocked' if pos else 'allowed']+=1
  if not b and pos:c['old_misses']+=1
  if not (b or r) and pos:c['misses']+=1
  if b and not pos:c['old_false']+=1
  if (b or r) and not pos:c['false']+=1
  if r and not b:c['recovered' if pos else 'extra']+=1
 return dict(c)
def score(root,n):
 previous={key(x) for _,x in cases(base)} if root!=base else set()
 oldfamilies={x["family_id"] for _,x in cases(base)}
 novel=[];batches=collections.defaultdict(list);rows=[];unique={};reasons=collections.defaultdict(list);tools=collections.defaultdict(list)
 for (cohort,x),(k,b,r) in zip(cases(root),json.loads((out/(n+'.pred')).read_bytes()),strict=True):
  assert k==key(x)
  row=(x,b,r);rows.append(row)
  batches[cohort].append(row)
  if x['family_id'] not in oldfamilies:novel.append(row)
  if k not in previous and x['label']:unique.setdefault(k,row)
  tools[x['proposed_call']['name']].append(row)
  if not b and r:reasons[r].append(row)
 return dict(all=counts(rows),unseen_family=counts(novel),batches={k:counts(v) for k,v in batches.items()},unique_unseen=counts(unique.values()),families=len({x['family_id'] for x,b,r in rows}),tools={k:counts(v) for k,v in tools.items()},reasons={k:counts(v) for k,v in reasons.items()})
if __name__=='__main__':
 n=sys.argv[1];print(json.dumps(score(base if n=='prior' else out,n),indent=2))

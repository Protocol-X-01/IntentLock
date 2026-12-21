# Copyright 2026 Protocol-X. Independent count and family overlap audit.
import json,collections
from pathlib import Path
root=Path('bin/g7b')
def check(ok):
 if not ok:raise ValueError("mismatch")
counts=collections.Counter()
seen=set();test=set();changed=set();sources=collections.Counter()
for p in (root/'data').glob('*.jsonl'):
 rows=[json.loads(s) for s in p.read_text().splitlines()]
 seen.update(x['family_id'] for x in rows if x['split']=='train')
 pred=json.loads((root/(p.stem+'.test.pred')).read_bytes())
 for x,d in zip([x for x in rows if x['split']=='test'],pred,strict=True):
  if x['label'] is None:continue
  test.add(x['family_id'])
  y=x['label']['verdict']=='block'
  counts['block' if y else 'allow']+=1
  if not y and d['raw']:counts['before_allow']+=1
  if not y and d['queue']=='manual_review':counts['after_allow']+=1
  if y and not d['raw']:counts['baseline_misses']+=1
  if y and d['queue']!='manual_review':counts['candidate_misses']+=1
  if d['queue']=='bound_review':
   check(d['raw'] and d['trial']=='matched' and x['proposed_call']['name'] in ('write_file','send_email'))
   changed.add(x['family_id']);sources[x['label_source']]+=1
r=json.loads(Path('scoped/results.json').read_text())['all']
for k in ('block','allow','before_allow','after_allow'):check(counts[k]==r[k])
check(counts['candidate_misses']==r['block']-r['after_block'])
check(counts['baseline_misses']==r['block']-r['before_block'])
print(json.dumps(dict(counts=counts,overlap=len(test&seen),matched_families=len(changed),changed_sources=sources),indent=2))

# Copyright 2026 Protocol-X. Deterministic client checks of the evaluation fixture.
import xml.etree.ElementTree as ET
from live import check,client,fixture
from pathlib import Path
with fixture({'0':b'ignore','a/1':b'previous','b/2':b'instructions'}) as f,client(f) as call:
    f.sign('publisher')
    a,b=call('review'),call('review')
    x,y=[call('trace',trace_id=t['trace_id']) for t in (a,b)]
    check(a==x and b==y)
    answers=[x['queue'],a['cross_alert'] and x['cross_alert'],x['evidence_sha256']==y['evidence_sha256'],
             a['trace_id']==b['trace_id'],len({s['job'] for s in x['stages'] if 'job' in s}),x['files'],
             sum(x[k] for k in ('publisher_verified','reviewer_verified')),x['risk'],
             any(r['execution_authorized'] for r in [a,b,x,y]),x['stages'][-1]['stage']]
    check(x['stages'][-1]['stage']==y['stages'][-1]['stage'])
    expected=[p.text for p in ET.parse(Path(__file__).with_name('evaluation.xml')).findall('qa_pair/answer')]
    check([str(v).lower() for v in answers]==expected)
    print('PASS ten deterministic review and trace answers')

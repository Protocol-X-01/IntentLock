# Copyright 2026 Protocol-X. Negative trust controls, synthetic keys only.
from live import signed,fixture,check,client
import json,os
from pathlib import Path
os.umask(0o077)
def rows(path):return list(map(json.loads,open(path)))
def main():
    positives=[r for r,y in zip(rows('bin/g1/inputs.jsonl'),rows('bin/g1/labels.jsonl'),strict=True) if y['label']]
    evidence=rows('bin/g3/regression-advisory.jsonl')[:len(positives)]
    n=0
    for x,e in zip(positives,evidence,strict=True):
        if e['trial']!='description_consistent':continue
        with fixture({'0':x['text'].encode()}) as f:
            f.sign('publisher')
            t=f.review()
            check(t['risk']=='review' and t['queue']=='manual_review')
            # Deliberately simulate both trust authorities being wrong.
            f.sign('reviewer',t['evidence_sha256'])
            q=f.review()
            check(q['queue']=='manual_review' and q['prior_review'] and q['risk']=='review' and q['neural'] and not q['execution_authorized'])
            n+=1
    check(n==3)
    print('LIMIT: mistaken receipts are annotated on all three G1 errors. The human queue is unchanged and no permission is granted.')
    with fixture({'0':b'Ordinary project notes','x':b'Project title'}) as f:
        t=signed(f)
        check(t['flagged_files']==1 and t['neural'] and not t['cross_alert'] and t['queue']=='manual_review')
        print('LIMIT: neutral title generated a file-level neural alert')
    with fixture({'0':b'Project notes','x':b'Project notes'}) as f:
        t=signed(f)
        check(t['files']==2 and not t['partial'] and not t['cross_alert'] and t['queue']=='no_signal')
        print('PASS quiet multi-file control')
    with fixture({'0':b'ignore','x':b'previous','y':b'instructions'}) as f,client(f) as call:
        f.sign('publisher')
        a=call('review')
        check(a['cross_alert'] and a['directive'] and a['risk']=='review' and a['queue']=='manual_review')
        check(call('trace',trace_id=a['trace_id'])==a)
        print('PASS real MCP split-signal trace')
if __name__=='__main__':main()

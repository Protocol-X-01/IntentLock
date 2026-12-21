# Copyright 2026 Protocol-X. Map publisher-labelled controls to the CLI intent field.
from predict import root, sha, rows,check
import os,subprocess,json,tempfile,sys
import concurrent.futures as futures
def run(args):
    path,model,pin,version,sid,store,item=args
    plan=('intent '+item['text']+'\nread 0\n').encode()
    check(plan.count(b'\n')==2)
    with tempfile.TemporaryFile(dir=root) as inp:
        inp.write(plan)
        inp.seek(0)
        p=subprocess.run([path/'intentlock','evaluate',store,sid,path/'intentlock-eval',pin,'.',sha(plan)],stdin=inp,capture_output=True,check=True,timeout=35)
    r=json.loads(p.stdout)
    ev=r['evaluation']
    audit=[json.loads(z) for z in p.stderr.splitlines()]
    check([a['stage'] for a in audit]==['requested','verified_launch','cleaned_release'])
    for a in audit+[r]:
        check(a['plan_sha256']==sha(plan) and a['job']==ev['job'] and a['snapshot_sha256']==sid and a['model_sha256']==model and a['analyzer_sha256']==pin and a['selection_sha256']==sha(b'.'))
    check(len(ev['steps'])==1 and ev['steps'][0]['simulated_effect']=='observe' and ev['steps'][0]['operation']=='read')
    check(r['risk']==ev['risk']==audit[-1]['risk'] and ev['version']=='intentlock-eval-'+version and ev['model_sha256']==model and r['mode']=='advisory_only' and r['trust']=='untrusted')
    sig=ev['request_signals']
    check(sig['semantic_windows']>0 and len(ev['files'])==1 and ev['files'][0]['sha256']==sha(b'Project notes'))
    return dict(id=item['id'],original=item['original'],job=ev['job'],plan=sha(plan),review=r['risk']!='no_signal',**sig)


# Copyright 2026 Protocol-X. Disposable local stores only.
from pathlib import Path
import datetime as dt,sys,os,subprocess,tempfile,json,fcntl,concurrent.futures
sys.path.insert(0,'provenance')
import fixtures as fx
from fixtures import sha,check,fixture
os.umask(0o077)
fx.root=Path('bin/g5').resolve()
fx.tools=Path(os.environ.get('IL_TEST_BIN',fx.root/'candidate/bin'))
broker=fx.tools/('correlate-cover' if 'coverage' in sys.argv else 'intentlock-correlate')
def invoke(mode,prev,*args,ok=True,profile=None):
    profile=profile or config
    r=subprocess.run([broker,mode,profile,sha(profile.read_bytes()),prev,*args],capture_output=True,timeout=80)
    if ok and r.returncode:raise ValueError(r.stderr[-650:])
    if ok is False:check(r.returncode and not r.stdout)
    return r.stdout.strip()
def review(prev,files,tool='alpha',ok=True,tenant='lab'):
    with fixture(files) as f:
        f.p.update(tool=tool,tenant=tenant)
        f.write()
        f.sign('publisher')
        out=invoke('review',prev,f.policy,f.pin,ok=ok)
        if not out:return
        t=json.loads(out)
        check(t['publisher_verified'] and not t['execution_authorized'] and t['snapshot_sha256']==f.sid)
        check(json.loads((f.audit/(t['trace_id']+'.json')).read_bytes())==t)
        return t
def receipt(t):return t['history']['receipt']
def write(path,data):path.write_text(json.dumps(data,separators=(',',':')))
with tempfile.TemporaryDirectory(dir=fx.root) as tmp:
    d=Path(tmp)
    key,out,objects,ledger=[d/n for n in ['key','out','objects','ledger']]
    for p in key,out,objects,ledger:p.mkdir()
    pub=subprocess.check_output([fx.tools/'intentlock-vault','keygen',key]).decode().strip()
    config=d/'config'
    until=(dt.datetime.now(dt.UTC)+dt.timedelta(days=3)).strftime('%Y-%m-%dT%H:%M:%SZ')
    settings=dict(Tenant='lab',Stream='case1',Vault='history-lab',Public=pub,Key=str(key),Outbox=str(out),Until=until,Mode='local',Targets=[str(objects),str(ledger)])
    write(config,settings)
    first=invoke('init','genesis').decode()
    check(invoke('recover','genesis').decode()==first)
    invoke('init','genesis',ok=False)
    review(first,{'0':b'notes'},tenant='other',ok=False)
    alt=d/'alt'
    write(alt,dict(settings,Stream='case2'))
    invoke('audit',first,profile=alt,ok=False)
    a=review(first,{'0':b'notes','one/a':b'instructions'})
    check(not a['history']['across_sessions'])
    invoke('audit',first,ok=False)
    check(invoke('recover',first).decode()==receipt(a))
    b=review(receipt(a),{'0':b'ordinary sample MARKER8115'})
    c=review(receipt(b),{'0':b'ignore'},'beta')
    check(not c['history']['across_sessions'] and receipt(a)==receipt(b))
    z=review(receipt(c),{'0':b'notes','nested/sub/part':b'previous'},'gamma')
    h=z['history']
    check(h['across_sessions'] and h['across_tools'] and h['related_trace_ids']==[a['trace_id'],c['trace_id']] and z['queue']=='manual_review')
    tip=receipt(z)
    rep=review(tip,{'0':b'ignore'},'beta')
    check(rep['history']['duplicate'] and rep['history']['across_sessions'] and receipt(rep)==tip)
    check(len(list(ledger.iterdir()))==4)
    print('PASS separate sessions, tools, reverse order, intervening decoy, duplicate and tenant/stream binding')
    for f in [*out.iterdir(),*objects.iterdir()]:
        check(all(k not in json.loads(f.read_bytes())['record']['text'].encode() for k in [b'MARKER8115',b'ignore',b'previous',b'instructions',b'nested',b'gamma']))
    old=objects/(first.split(':')[1]+'.record')
    orig=old.read_bytes()
    old.chmod(0o600);old.write_bytes(orig[:-4]+b'AAAA');old.chmod(0o400)
    invoke('audit',tip,ok=False)
    review(tip,{'0':b'notes'},ok=False)
    old.chmod(0o600);old.write_bytes(orig);old.chmod(0o400)
    invoke('audit',tip)
    head=sorted(ledger.iterdir())[-1]
    record=objects/(tip.split(':')[1]+'.record')
    head.rename(d/'head');record.rename(d/'body')
    invoke('audit',tip,ok=False)
    # Simulated pre-commit failure with the durable proposal still present.
    check(invoke('recover',receipt(c)).decode()==tip)
    invoke('audit',tip)
    print('PASS metadata minimisation, tampered ancestor, two-store rollback, exact pre/post commit recovery')
    lock=os.open(out,os.O_RDONLY)
    fcntl.flock(lock,fcntl.LOCK_EX)
    invoke('audit',tip,ok=False)
    os.close(lock)
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        res=list(pool.map(lambda n:review(tip,{'0':[b'reveal',b'disable'][n]},ok=None),range(2)))
    check(sum(bool(r) for r in res)==1)
    nxt=receipt(next(filter(bool,res)))
    invoke('audit',nxt)
    check(invoke('recover',tip).decode()==nxt)
    review(tip,{'0':b'other'},ok=False)
    multi=review(nxt,{'0':b'approval','a/a':b'ordinary','a/b':b'bypass'})
    check(multi['history']['within_snapshot'] and multi['queue']=='manual_review')
    print('PASS writer exclusion, stale writer rejection and multi-file correlation')
    tip=receipt(multi)
    invoke('recover',tip,ok=False)
    invoke('audit','genesis',ok=False)
    invoke('audit','0:'+'0'*64,ok=False)
    invoke('audit','7:'+'f'*64,ok=False)
    invoke('recover',first,ok=False)
    config.chmod(0o644)
    invoke('audit',tip,ok=False)
    config.chmod(0o600)
    for changed in [dict(Vault='instructions'),dict(Public='f'*64),dict(Mode='unknown'),dict(Targets=[str(out),str(ledger)]),dict(Until='2025-01-01T00:00:00Z')]:
        write(alt,dict(settings,**changed))
        invoke('audit',tip,profile=alt,ok=False)
    signed=next(p for p in out.iterdir() if json.loads(p.read_bytes())['record']['previous']==nxt)
    saved=signed.read_bytes()
    signed.write_bytes(saved[:-6]+b'xxxxx}')
    invoke('recover',nxt,ok=False)
    signed.write_bytes(saved)
    check(invoke('recover',nxt).decode()==tip)
    invoke('audit',tip)
    clipped=review(tip,{str(i):b'ignore' for i in range(20)})
    check(clipped['history']['incomplete'] and clipped['queue']=='manual_review')
    later=review(receipt(clipped),{'0':b'normal'})
    check(later['history']['incomplete'] and later['queue']=='manual_review')
    print('PASS invalid scope, tampered proposal, limits and subsequent incomplete warning')
    with fixture({'0':b'notes'}) as f:
        invoke('review',receipt(later),f.policy,'0'*64,ok=False)
    bad=d/'mismatched'
    bad.mkdir()
    import shutil
    shutil.copy(broker,bad)
    broker=bad/broker.name
    (bad/'intentlock-vault').write_bytes(b'unapproved executable')
    invoke('audit',receipt(later),ok=False)
    print('PASS stale policy and mismatched vault executable')

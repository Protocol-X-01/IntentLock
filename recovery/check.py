# Copyright 2026 Protocol-X. Disposable local credentials, no live providers.
from pathlib import Path
import datetime,hashlib,json,os,shutil,subprocess,tempfile
os.umask(0o077)
home=Path('bin/g13').resolve()
binpath=Path(os.environ.get('IL_TEST_BIN',home)).resolve()
dr=binpath/'intentlock-dr'
vault=binpath/'intentlock-vault'
def require(v):
 if not v:raise ValueError('invariant failed')
def enc(v):return json.dumps(v,separators=(',',':')).encode()
def sha(b):return hashlib.sha256(b).hexdigest()
def call(*args,data=b'',fail=False):
 p=subprocess.run(args,input=data,capture_output=True,timeout=10)
 if fail:
  require(p.returncode and not p.stdout);return
 if p.returncode:raise RuntimeError((args[1],p.stderr[-160:]))
 return p.stdout.strip()
def directory(n):
 p=root/n;p.mkdir();return p
def key(n):
 d=directory(n)
 return d,call(vault,'keygen',d).decode()
def record(prev,body):
 b=call(vault,'sign',author,'ops',prev,until,data=body.encode())
 return b,call(vault,'receipt','ops',public,data=b).decode()
def cli(site,*a,data=b'',fail=False):
 return call(vault,'local',*sites[site],'ops',public,*a,data=data,fail=fail)
def vote(q,keys,role,idx,admins,archive,fail=False):
 result=call(dr,role,*base,q['Tip'],archive,keys[idx][0],q['Action'],str(q['Site']),data=enc(dict(Challenge=q,Custodians=admins))+b'\n',fail=fail)
 if not fail:return json.loads(result)
def request(action,pin,archive,site):
 return subprocess.Popen([dr,action,*base,pin,archive,str(site)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
def read(p):
 raw=p.stdout.readline()
 if not raw:raise RuntimeError(p.stderr.read()[-160:])
 return json.loads(raw)
def reply(p,ev):
 p.stdin.write(enc(ev)+b'\n');p.stdin.flush()
def collect(q,ar,group):
 admins=[vote(q,cust,'custodian',i,None,ar) for i in [0,2]]
 votes=[vote(q,wit,'witness',i,admins,ar) for i in group]
 return dict(Custodians=admins,Witnesses=votes)
def complete(action,pin,ar,site,group=(0,1,2)):
 with request(action,pin,ar,site) as p:
  for phase in (action,'confirm'):
   q=read(p)
   require(q['Action']==phase and q['Site']==site and q['Tip']==pin)
   ev=collect(q,ar,group);reply(p,ev)
  result=read(p)
  require(not p.wait(5) and result['Result']=='verified_offline' and result['Tip']==pin and result['Challenge']==q and not result['ExecutionAuthorized'])
  return ev
def refused(p,ev):
 reply(p,ev)
 require(p.wait(5)!=0 and not p.stdout.read())
def run():
 global sites,base,author,public,cust,wit,until
 author,public=key('author')
 cust=[key('admin'+str(i)) for i in range(3)]
 wit=[key('witness'+str(i)) for i in range(4)]
 sites=[[str(directory(str(i)+suffix)) for suffix in ('objects','ledger')] for i in range(3)]
 until=(datetime.datetime.now(datetime.UTC)+datetime.timedelta(days=3)).strftime('%Y-%m-%dT%H:%M:%SZ')
 first,g=record('genesis','restricted history 1')
 cli(0,'init',data=first)
 cfg=directory('cfg')
 policy=enc(dict(Vault='ops',Public=public,Genesis=g,Mode='local-lab',Sites=sites,Custodians=[x[1] for x in cust],Witnesses=[x[1] for x in wit]))
 policyfile=cfg/'policy.json';policyfile.write_bytes(policy);policyfile.chmod(0o400)
 base=[cfg,sha(policy)]
 for d,_ in wit:
  call(dr,'enroll',*base,d)
  call(dr,'enroll',*base,d,fail=True)
 call(dr,'enroll',*base,author,fail=True)
 a=directory('copy-a');b=directory('copy-b')
 call(dr,'export',*base,g,a,'0')
 old=complete('audit',g,a,0)
 complete('restore',g,a,1)
 previous=g
 for n in range(2,9):
  raw,tip=record(previous,'restricted history '+str(n))
  cli(0,'commit',previous,data=raw)
  previous=tip
 for ar in (a,b):call(dr,'export',*base,tip,ar,'0')
 complete('audit',tip,a,0)
 print('PASS eight signed revisions, two verified exports and witnessed primary')
 with request('restore',tip,a,1) as p:
  q=read(p)
  admin=vote(q,cust,'custodian',0,None,a)
  vote(q,wit,'witness',3,[admin],a,True)
  refused(p,dict(Custodians=[admin],Witnesses=[]))
 with request('restore',tip,a,1) as p:
  read(p);refused(p,old)
 with request('restore',tip,a,1) as p:
  q=read(p);ev=collect(q,a,[0,1]);refused(p,ev)
 cli(1,'audit',g)
 print('PASS single custodian, stale signatures and insufficient witnesses withheld before write')
 # Lose the primary site entirely. A retained archive permits exact-prefix recovery.
 for path in sites[0]:Path(path).rename(path+'-offline')
 with request('restore',tip,b,1) as p:
  q=read(p);ev=collect(q,b,[0,1,2]);reply(p,ev)
  verify=read(p)
  require(verify['Nonce']!=q['Nonce'] and verify['Action']=='confirm')
  refused(p,ev)
 cli(1,'audit',tip)
 complete('restore',tip,b,1)
 print('PASS primary loss, prefix resume, fresh confirmation required and idempotent retry')
 # Simulate a compromised author and separate forked archive with correct original signatures.
 rogue=directory('fork')
 shutil.copy(a/'000000000001.record',rogue)
 fork,fp=record(g,'competing history')
 f=rogue/'000000000002.record';f.write_bytes(fork);f.chmod(0o400)
 # One witness administrator resets its local history. A lagging witness has never seen the new tip.
 for f in wit[0][0].glob('*.anchor'):f.unlink()
 for bad,ar in [(g,a),(fp,rogue)]:
  with request('restore',bad,ar,2) as p:
   q=read(p);ev=collect(q,ar,[0,3])
   for i in (1,2):vote(q,wit,'witness',i,ev['Custodians'],ar,True)
   refused(p,ev)
 require(not list(Path(sites[2][1]).iterdir()))
 print('PASS stale restore and signed fork withheld despite one reset witness plus one lagging witness')
 # A blocked fork can pin a lagging honest witness to the competing branch.
 # One reset witness must remain isolated. No progress when only two honest votes remain.
 with request('restore',tip,b,2) as p:
  q=read(p);ev=collect(q,b,[1,2])
  for i in (0,3):vote(q,wit,'witness',i,ev['Custodians'],b,True)
  refused(p,ev)
 print('PASS conflicting witness histories fail closed without automatic reset')
 # Independently retained transfer copy rejects one altered historical record.
 corrupt=b/'000000000003.record'
 corrupt.chmod(0o600);corrupt.write_bytes(fork);corrupt.chmod(0o400)
 call(dr,'audit',*base,tip,b,'1',fail=True)
 call(dr,'audit',cfg,'a'*64,tip,a,'1',fail=True)
 print('PASS archive substitution and incorrect policy pin')
with tempfile.TemporaryDirectory(dir=home) as d:
 root=Path(d)
 run()

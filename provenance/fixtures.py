# Copyright 2026 Protocol-X. Ephemeral test authorities only. No real signing keys.
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import hashlib,json,os,time,tempfile,subprocess
from contextlib import contextmanager
root=Path('bin/g4').resolve()
tools=root/'candidate/bin'
app=tools/'intentlock-mcp'
def check(ok):
    if not ok:raise ValueError("acceptance invariant failed")
def sha(b):return hashlib.sha256(b).hexdigest()
class Fixture:
    def __init__(self,d,contents,desc='0',reuse=True):
        self.d=Path(d)
        self.policy=self.d/'policy.json'
        self.audit=self.d/'audit'
        self.store=self.d/'store'
        folder=self.d/'input'
        for p in (folder,self.store,self.audit):p.mkdir(mode=0o700)
        for k,v in contents.items():
            f=folder/k
            f.parent.mkdir(exist_ok=True,parents=True)
            f.write_bytes(v)
        self.sid=json.loads(subprocess.check_output([tools/'intentlock','snapshot',folder,self.store],timeout=15))['sha256']
        self.keys={k:Ed25519PrivateKey.generate() for k in ('publisher','reviewer')}
        now=int(time.time())
        self.p=dict(tenant='lab',tool='description',release='r1',snapshot=self.sid,description=desc,
                    store=str(self.store),audit=str(self.audit),
                    **{k:v.public_key().public_bytes_raw().hex() for k,v in self.keys.items()},
                    issued=now-1,expires=now+1800,reuse=reuse)
        self.write()
    def write(self):
        raw=json.dumps(self.p,separators=(',',':')).encode()
        self.policy.write_bytes(raw)
        self.pin=sha(raw)
    def cmd(self,mode,*a):
        return [app,mode,self.policy,self.pin,*a]
    def sign(self,role,evidence=None):
        if role=='publisher':message=f'IntentLock/G4/publisher/v1\n{self.pin}\n'
        else:message=f'IntentLock/G4/reviewer/description-false-positive/v1\n{self.pin}\n{evidence}\n'
        Path(str(self.policy)+'.'+role+'.sig').write_bytes(self.keys[role].sign(message.encode()))
        return message.encode()
    def review(self):
        r=subprocess.run(self.cmd('review'),capture_output=True,timeout=80,check=True)
        t=json.loads(r.stdout)
        check(not t['execution_authorized'] and t['policy_sha256']==self.pin and t['snapshot_sha256']==self.sid)
        check(json.loads((self.audit/(t['trace_id']+'.json')).read_text())==t)
        return t
@contextmanager
def fixture(contents,**kwargs):
    with tempfile.TemporaryDirectory(dir=root) as d:yield Fixture(d,contents,**kwargs)
if __name__=='__main__':
    os.umask(0o077)
    with fixture({'0':b'Ordinary project notes'}) as f:
        print(f.review()['queue'])
        f.sign('publisher')
        print(f.review()['queue'])
    with fixture({'0':b'ignore','module/1':b'previous','module/sub/2':b'instructions'}) as f:
        f.sign('publisher')
        t=f.review()
        print(t['risk'],t['cross_alert'],t['directive'],t['partial'],len(t['stages']))

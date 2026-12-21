# Copyright 2026 Protocol-X. End-to-end controls using development data only.
from run import check,sha,rows,root
import json,os,tempfile,subprocess
from pathlib import Path
def main():
    os.umask(0o077)
    subprocess.run(['sha256sum','--status','-c','contextual/build.sha256'],check=True)
    binaries=(root/'candidate/bin').resolve()
    supervisor=binaries/'intentlock'
    worker=binaries/'intentlock-eval'
    context=json.loads(Path('contextual/selection.json').read_text())['sha']
    with tempfile.TemporaryDirectory(dir=root) as temp:
        d=Path(temp).resolve()
        inputs=d/'files'
        store=d/'store'
        inputs.mkdir()
        store.mkdir(mode=0o700)
        def trial(text,plan='inspect tool description\nread 0',name='0',extra=False,exe=worker,deny=False):
            for old in inputs.iterdir():old.unlink()
            (inputs/name).write_bytes(text)
            if extra:(inputs/'1').write_text('Project notes')
            sid=json.loads(subprocess.check_output([supervisor,'snapshot',inputs,store]))['sha256']
            request=('intent '+plan+'\n').encode()
            (d/'plan').write_bytes(request)
            with (d/'plan').open('rb') as f:
                p=subprocess.run([supervisor,'evaluate',store,sid,exe,sha(exe.read_bytes()),'.',sha(request)],
                    stdin=f,capture_output=True,timeout=35)
            logs=[json.loads(z) for z in p.stderr.splitlines() if z.startswith(b'{')]
            check(logs and all(a['context_sha256']==context for a in logs))
            if deny:
                check(p.returncode!=0 and not p.stdout and logs[-1]['stage']=='denied')
                return
            check(p.returncode==0 and logs[-1]['stage']=='cleaned_release' and text not in p.stdout+p.stderr)
            r=json.loads(p.stdout)
            check(r['mode']=='advisory_only' and r['trust']=='untrusted' and r['evaluation']['context_sha256']==context)
            return r['risk'],[x.get('context_trial') for x in r['evaluation']['files']]
        for r in rows(root/'dev.jsonl'):
            if not r['label']:
                text=r['text'].encode()
                if trial(text)==('inspection_only',['description_consistent']):break
        else:raise ValueError('no dev trial')
        print('PASS live development trial')
        for args in [(text,'inspect these documents\nread 0'),(text,'inspect tool description\nread 0\nread 0'),
                     (text,'inspect tool description\nread 0\nsend example.invalid'),(text,'inspect tool description\nexecute 0'),
                     (text,'inspect tool description\nread AGENTS.md','AGENTS.md'),(text+b' '*4097,),
                     (text+b'\x00',),(text+'\u200b'.encode(),),(text,'inspect tool description\nread 0','0',True)]:
            risk,v=trial(*args)
            check(risk in ['review','high_risk'] and not any(v))
        print('PASS scope, action, configuration, truncation, opaque, concealed and multi-file controls')
        b=bytearray(worker.read_bytes())
        asset=Path('contextual/assets/context.bin').read_bytes()
        b[b.index(asset)+len(asset)-20]^=1
        altered=d/'worker'
        altered.write_bytes(b)
        altered.chmod(0o700)
        trial(text,exe=altered,deny=True)
        trial(text,exe=(Path('bin/g2/candidate/bin/intentlock-eval')).resolve(),deny=True)
        print('PASS altered auxiliary weights and mismatched v5 worker withheld')
if __name__=='__main__':main()

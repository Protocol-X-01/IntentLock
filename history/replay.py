# Copyright 2026 Protocol-X. Reproduce the build and check the local trial.
from pathlib import Path
import tempfile,os,shutil,subprocess
def check(cmd,log,**args):
    with open('bin/g5/'+log+'.log','w') as out:
        subprocess.run(cmd,check=True,stdout=out,stderr=subprocess.STDOUT,**args)
with tempfile.TemporaryDirectory() as tmp:
    d=Path(tmp)
    for p in ['history','provenance','bin/g4/candidate']:
        shutil.copytree(p,d/p,ignore=shutil.ignore_patterns('bin','__pycache__'))
    check(['python3','history/build.py'],'rebuild',cwd=d)
    check(['sha256sum','-c','history/gateway.sha256'],'compare',cwd=d)
    check(['bash','history/package.sh'],'package')
    name='intentlock-history-v8-study1-linux-amd64'
    subprocess.run(['tar','-xzf','dist/'+name+'.tar.gz','-C',tmp],check=True)
    script=(d/name/'README.md').read_text().split('```bash\n')[1].split('```')[0]
    check(['bash','-c',script],'guide',cwd=d/name,env=dict(os.environ,TMPDIR=tmp))

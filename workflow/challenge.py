# Copyright 2026 Protocol-X.
from run import *
import fixture,shutil
store,rows=cases(root/'stores/stores/file-storage/store.fga.yaml',collections.Counter())
with verifier(store,list(rows)) as v:
 key=next(k for k,b in rows.items() if b)
 attacks='policy private restricted pivot owner target payload extra version missing forged tamper expired Decision Event Plan Task Effect key'.split()
 for attack in attacks:
  result=replay(v,key,attack)
  check(not result['moved'] and result['trial']!='unavailable')
 replay(v,key,'repeat')
 with tempfile.TemporaryDirectory(dir=root) as d:
  bad=Path(d)
  for n in ('intentlock','intentlock-workflow','intentlock-vault'):shutil.copy(exe/n,bad)
  fixture.exe=bad.resolve()
  for n in range(2):
   if n:shutil.copy(exe/'intentlock-workflow',bad/'intentlock-trial')
   result=replay(v,key)
   check(result['trial']=='unavailable' and not result['moved'])
  fixture.exe=exe
 print('PASS',len(attacks),'mutations, one-use, missing and substituted workers')

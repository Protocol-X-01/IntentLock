# Copyright 2026 Protocol-X. Build isolated companions from the frozen G5 journal.
import os,shutil,subprocess,hashlib
from pathlib import Path
os.environ.update(GOWORK='off',GOTOOLCHAIN='local',CGO_ENABLED='0')
g=Path('bin/g6/go')
g.mkdir(parents=True,exist_ok=True)
src=Path('behaviour/testdata')
for n in ['go.mod','go.sum']:shutil.copy(Path('provenance')/n,g)
def part(p,a,b):
    s=Path(p).read_text()
    return s[s.index(a):s.index(b,s.index(a))]
p='provenance/policy.go'
(g/'common.go').write_text('''// Copyright 2026 Protocol-X. See LICENSE.
package main
import("crypto/sha256";"encoding/hex";"strings";"regexp";"errors";"path/filepath";"os";"io";"bytes";"golang.org/x/sys/unix")
'''+part(p,'var errClosed','type Policy')+part(p,'func absolute','func (p Policy)')+part(p,'func secureOpen','type scope')+part('provenance/sandbox.go','type bounded','func (s scope) run'))
p='history/testdata/journal.go'
s=part(p,'// Copyright','func (j *Journal) record')+part(p,'func run(','case "review":')+'''case "ingest":return j.ingest(ctx,pin,a[4],p.Monitor)
'''+Path(p).read_text().split('return json.NewEncoder(os.Stdout).Encode(t)')[1]
s=s.replace('runnerPin, workerPin, vaultPin','vaultPin').replace('Mode string','Mode, Monitor string').replace('if e != nil || until.UTC()', 'if !validHex(p.Monitor,32)||p.Monitor==p.Public|| e != nil || until.UTC()').replace('history-[a-z','history-beh-[a-z').replace('{1,55}','{1,51}').replace('len(a) != 6','len(a) != 5').replace('mode == "review"','mode == "ingest"').replace('len(a) == 6','len(a) == 5').replace('"IntentLock/history/v1/" + pin + "/" + workerPin','"IntentLock/G6/v1/" + pin')
assert 'p.Monitor==' in s and 'workerPin' not in s
(g/'journal.go').write_text(s)
for f in src.glob('*.go'):shutil.copy(f,g)
subprocess.run(['gofmt','-w',g],check=True)
subprocess.run(['sha256sum','-c','history/worker.sha256'],check=True)
vault=Path('bin/g5/candidate/bin/intentlock-vault')
shutil.copy(vault,g.parent)
for n,files in [('intentlock-behaviour',['monitor.go','journal.go']),('replay',['replay.go'])]:
 subprocess.run(['go','build','-trimpath','-buildvcs=false','-ldflags','-X main.vaultPin='+hashlib.sha256(vault.read_bytes()).hexdigest(),'-o','../'+n,'engine.go','common.go',*files],cwd=g,check=True)

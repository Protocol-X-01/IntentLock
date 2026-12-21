#!/bin/bash
# Run on the independent verifier with disposable, pre-enrolled hardware fixtures.
set -euo pipefail
umask 077
if [[ $# != 11 ]]; then
  printf '%s\n' "usage: accept.sh appliance matching-connector altered-connector approval altered-approval manifest reviewer provisioner-seed bundle matching-inspect altered-inspect" >&2
  exit 64
fi
binary=$1
matching=$2
altered=$3
approval=$4
altered_approval=$5
manifest=$6
reviewer=$7
provisioner=$8
bundle=$9
inspect=${10}
altered_inspect=${11}
python3 - "$approval" "$altered_approval" <<'PYPLAN'
import json, sys
from pathlib import Path

good, altered = [json.loads(Path(name).read_bytes())["Plan"] for name in sys.argv[1:]]
if good["Target"]["Launch"] != altered["Target"]["Launch"]:
    raise SystemExit("Both approvals must use the same reference launch measurement")
PYPLAN
workspace=$(mktemp -d)
trap 'rm -rf -- "$workspace"' EXIT
release_status=0
"$binary" audit-launch "$altered" "$altered_approval" "$manifest" "$reviewer" "$provisioner" </dev/null >"$workspace/altered" || release_status=$?
if [[ "$release_status" != 42 ]]; then
  printf 'FAIL expected authenticated launch mismatch (42), got %s\n' "$release_status" >&2
  exit 1
fi
[[ ! -s "$workspace/altered" ]]
inspect_status=0
timeout 30 "$altered_inspect" >"$workspace/inspect-bad" || inspect_status=$?
if [[ "$inspect_status" != 1 ]]; then
  printf '%s\n' "FAIL altered guest inspection did not return a broker refusal" >&2
  exit 1
fi
[[ ! -s "$workspace/inspect-bad" ]]
"$binary" release "$matching" "$approval" "$manifest" "$reviewer" "$provisioner" <"$bundle"
timeout 30 "$inspect" >"$workspace/inspect-good"
python3 - "$workspace/inspect-good" "$bundle" <<'PY'
import hashlib,json,sys
from base64 import b64decode
from pathlib import Path
result=json.loads(Path(sys.argv[1]).read_bytes())
policy=b64decode(json.loads(Path(sys.argv[2]).read_bytes())["Policy"],validate=True)
assert result["/il18/meta/policy"] == hashlib.sha256(policy).hexdigest()
PY
printf '%s\n' "PASS matching hardware release and protected witness read, altered guest refused"

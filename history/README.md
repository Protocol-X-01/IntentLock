# IntentLock IL-G5 · persistent correlation

Controlled Linux amd64 candidate, 21 December 2026. Use the trusted one-shot Go broker for each assessment. It runs the v8 sandbox on the complete snapshot and isolates the tool description where applicable. It preserves the G4 provenance checks and raw risk. A correlation warning changes only the review queue. Execution stays disabled. Existing launcher and MCP sessions do not automatically use this broker.

## Trust and setup

Run on a trusted host with the sandbox prerequisites in SANDBOX.md. Keep executables in a protected, immutable installation. Verify the delivery against an independently obtained digest. Use a trusted clock and supervisor. The supervisor owns all arguments, especially the policy, profile, stream membership and expected receipt. Never let a tool or model choose these. Bind each campaign to its own tenant, vault name, key, store and private proposal directory. Do not mix instruction and history keys or namespaces. Never pass history text into a prompt. Use separate OS identities or a management service to isolate the broker from untrusted callers. The broker can sign online. A compromised broker or key falls outside this protection.

The private profile is a compact JSON object in the exact order below, UTF-8 without a final newline. Pin its SHA-256 through independent configuration management. Example for a fresh local trial from the extracted package directory, with Bash, Python 3 and GNU date:

```bash
set -euo pipefail
umask 077
trial=$(mktemp -d)
mkdir "$trial"/{key,outbox,objects,ledger}
pub=$(./intentlock-vault keygen "$trial/key")
until=$(date -u -d '+2 days' +%FT%TZ)
python3 - "$trial" "$pub" "$until" >"$trial/profile" <<'PY'
import json,sys
d,pub,until=sys.argv[1:]
p=dict(Tenant="lab",Stream="case1",Vault="history-lab",Public=pub,
       Key=d+"/key",Outbox=d+"/outbox",Until=until,Mode="local",
       Targets=[d+"/objects",d+"/ledger"])
sys.stdout.write(json.dumps(p,separators=(",",":")))
PY
config=("$trial/profile" "$(sha256sum "$trial/profile" | cut -d' ' -f1)")
tip=$(./intentlock-correlate init "${config[@]}" genesis)
./intentlock-correlate audit "${config[@]}" "$tip"
```

This shell variable lasts only for the demonstration. Before accepting work, durably retain the receipt outside the vault, outbox and rollback domain. For each invocation use the current independent receipt. Create the private G4 policy and detached attestations as described in [POLICY.md](POLICY.md). The tenant must match. Evidence depends on the v8 executable pins, so obtain fresh reviewer attestations.

```bash
./intentlock-correlate review "${config[@]}" "$tip" "$policy" "$policy_sha256"
```

On success parse stdout as one trace. Compare-and-swap the external receipt from the supplied value to `history.receipt` before releasing the result. Keep the audit directory and stderr logs private. Serialize this sequence per stream. A busy writer fails immediately. A stale receipt, failed CAS, nonzero exit, invalid output or timeout means no usable decision. Reconcile a lost response with the **last independently confirmed** receipt:

```bash
./intentlock-correlate recover "${config[@]}" "$tip"
```

Recovery authenticates the exact signed proposal in the outbox. It checks whether the successor is already current or attempts that same commit against the predecessor. Audit the returned receipt, promote independently and rerun the review. For interrupted initialisation use genesis only when reconciling that initial proposal. If no proposal exists, audit the known tip before retrying. A missing proposal plus a mismatched tip requires operator investigation. Never reset to genesis or adopt an observed backend head. Retain proposals securely for recovery. A crash can leave a private, unused .draft file. Investigate orphaned cloud versions under the existing vault procedures.

## Storage and limits

The broker calls the pinned vault binary. Local storage tests signature, chain and rollback handling with an external tip. It has no provider retention guarantee. For provisioned WORM deployments see VAULT.md and MULTICLOUD.md. Mode aws takes bucket, owner and DynamoDB table ARN. Mode multi adds Azure account, container, B2 region and bucket in that order. Existing vault authentication and deployment approval requirements apply. Use a dedicated restricted process environment. Cloud mode forwards INTENTLOCK_ variables only to backend commands. No cloud retention or credentialed round trip was exercised for this candidate.

A signed checkpoint binds the exact profile and worker to a bounded window. The full predecessor chain is audited before decisions and after commits. Cost grows with revision count. The fixed whole-second UTC deadline applies to all revisions. Schedule controlled migration before expiry, key rotation, path changes or worker upgrades. Automatic migration and multi-host receipt coordination are outside the binary. Budget for immutable storage and growth of the private outbox. The five-minute command timeout can become a limiting factor on long cloud chains.

* Within a snapshot and across sessions the detector joins contiguous intervals of nine existing compact directive rules, including reordered modules. A fragment needs at least three ASCII letters after punctuation stripping, case folding and full-width conversion. Interior shards must fill a normalized file. Leading and trailing shards can sit at document boundaries. File contents alone contribute intervals. File names remain subject to the existing evaluator. This is bounded pattern correlation. It can miss short, paraphrased, encoded or embedded fragments and can join unrelated text.
* A complete path must include the current snapshot. Separate tool names with repeated directive, concealed or lexical alerts also trigger review. Related trace IDs identify contributors, including alternative paths. The attribution unit is a reviewed snapshot and tool, not a proof of intent or of execution order.
* Up to 32 intervals per assessment and 64 distinct relevant snapshots within 24 hours. Duplicates use the snapshot hash, preserve first attribution and do not extend expiry. Clean observations without intervals, hard flags or incomplete coverage get local traces only. Clipped, opaque, partially assessed or prematurely evicted evidence marks history incomplete and forces manual review while relevant. The window limits matching, not retention.
* Stored metadata includes timestamps, opaque IDs, snapshot, evidence and tool hashes, rule offsets and flags. Offsets reveal known fragments and hashes can be guessed. Protect them as sensitive. No raw file text or paths are included in the checkpoint. The external receipt, wall clock and signer must remain trustworthy. A coordinated rollback including the external receipt can defeat freshness.

## Local reproduction

From the source root with the frozen G4 candidate and original toolchain available, run `python3 history/build.py` in a fresh output tree. Existing candidate builds are preserved. Use `bash history/qualify.sh` with STRACE pointing at strace, then `bash history/check.sh` and `bash history/package.sh`. The build stages Go sources under bin/g5 from history/testdata and the existing G4 sources. It checks the frozen executable hashes. The archive includes per-binary CycloneDX inventories. See VERIFICATION.md for evidence and open gates.

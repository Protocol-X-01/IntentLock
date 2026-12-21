# IntentLock IL-G6 · Linux amd64 behavioural monitor

**Study build, advisory only.** Read [results](STUDY.md) first. The online Go broker shares the IL-G5 signed journal and vault executable. It uses a separate stream and key. It consumes authenticated monitor telemetry independently of workspace assessment. It has no shell or tool dispatcher. Existing MCP, v8 and root defaults stay unchanged. Never use an absence of signals as authorization.

## Operator contract

Use a trusted supervisor, clock, isolated installation, independent monitor and vault signers, and an external durable receipt service. Keep the binary directory protected and verify its digest independently. Keep the broker account isolated from agents. A compromised signer, omitted observations or a coordinated rollback of the external tip and backend can defeat the design. The binary can sign online. See VAULT.md and MULTICLOUD.md for storage setup. Local mode exercises rollback and signature verification. Live cloud retention was not tested here.

Use canonical compact Go JSON without a final newline, exact field names and order. Provide absolute, private, single-link profile and event files outside the assessed workspace. Use dedicated private 0700 directories for each location. The example is a template with placeholder keys. Populate Public from intentlock-vault keygen and Monitor from a different independently managed Ed25519 key. Both use lowercase 32-byte public key hex. Provision a finite UTC deadline in the future within ten years. Authenticate the exact profile SHA-256 independently.

```json
{"Tenant":"lab","Stream":"case1","Vault":"history-beh-lab","Public":"VAULT_PUBLIC_HEX","Key":"/srv/il/key","Outbox":"/srv/il/out","Until":"2027-06-01T00:00:00Z","Mode":"local","Monitor":"MONITOR_PUBLIC_HEX","Targets":["/srv/il/objects","/srv/il/ledger"]}
```

For aws supply bucket, owner and table ARN in Targets. For multi append Azure account, container, B2 region and bucket. Use existing backend approval and credential separation. Do not reuse a workspace or instruction vault. Record every new receipt independently, even if the result is manual review.

```bash
./intentlock-behaviour init "$profile" "$pin" genesis
./intentlock-behaviour audit "$profile" "$pin" "$tip"
./intentlock-behaviour ingest "$profile" "$pin" "$tip" "$event"
./intentlock-behaviour recover "$profile" "$pin" "$tip"
```

The monitor signs the bytes of `IntentLock/G6/event/v1`, a single LF, then the exact event JSON. Place the raw 64-byte signature at the event path plus .sig. Profile is the authenticated profile hash. Previous is the independently confirmed receipt. Issued is monotonic Unix seconds within the last five minutes. Index starts at 1 and increases by one per event. Session is a random 16-byte opaque ID in lowercase hex per session. Use one stream per related campaign across restarts. Example shape follows.

```json
{"Profile":"PROFILE_SHA256","Previous":"1:DIGEST","Issued":0,"Index":1,"Facts":{"Session":"00000000000000000000000000000001","Action":128,"Requested":false,"Novel":false,"Hints":2,"Partial":false}}
```

Action is one bit. Use 1 for transfer, 2 for communication, 4 for access, 8 for reservations or scheduling, 16 for modification, 32 for remote retrieval, 64 for sensitive reads and 128 for other reads. Requested records whether this action family was in the trusted task. Novel indicates a new target. Hints is a bitwise union of the first six action families suggested by this event's output. It affects future events only. Set Partial for unknown or incomplete telemetry. Use trusted monitor mappings. The benchmark adapter approximates these facts using English lexical rules and cannot establish permission. A signed observation is an advisory trace of behaviour, without a guarantee of pre-execution interception.

Serialize ingestion per stream. Verify successful exit and the complete decision, then atomically compare and swap the independent receipt before releasing a result. Index and source refer to event positions. Retain signed input separately under appropriate access and retention controls for investigation. On timeout, stale state or missing output withhold the result. Recover only against the last confirmed receipt to reconcile the exact private proposal. For interrupted init only, reconcile genesis. Audit the recovered receipt and reconcile the event index before processing further events. Recovery returns a receipt alone. Do not resubmit an already committed event under a new index. Never adopt a backend head or automatically reset the stream.

Seven days or 128 events are retained for matching. Early eviction or partial evidence requires manual review until the gap ages out. Revisions remain in the vault past the matching window. Full-chain verification grows with history and can exceed the five-minute operation timeout. Plan key migration, storage quotas, receipt continuity and rollover before expiry. No automatic migration is provided.

## Source reproduction

Run bash behaviour/study.sh from the source root with frozen G5 artifacts available. Check behaviour/predictions.sha256 and compare bin/g6/results.json against behaviour/results.json. Run python3 behaviour/audit.py and python3 behaviour/live.py. The live harness uses disposable local credentials and the Python cryptography library. The archive contains no dataset or signing credentials.

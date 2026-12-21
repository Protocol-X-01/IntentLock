# IL-G7B · scoped task and destination trials

Linux amd64 advisory candidate. Read STUDY.md before using it. This opt-in broker preserves the underlying warning, requires a separate task grant and confines a static Go trial analyzer with the existing disposable sandbox. The default launcher, MCP and previous monitor are unchanged. The broker never executes the requested operation.

## Boundary

Use a trusted supervisor to provision a fresh, dedicated stream per tenant, principal, task and destination. Pin the complete profile independently. Protect installation paths, signer and monitor identities, clock, audit sink, outbox and current receipt from callers. Use different administrative authorities for the vault, monitor and approval key. Key inequality alone cannot prove independence. No shell or tool access as the broker account may be granted to the agent. See SANDBOX.md, VAULT.md and MULTICLOUD.md for prerequisites. Live cloud writes and retention remain untested here.

The following command forms accept administrator-owned absolute file paths. Serialize per stream. Promote receipts by independent compare-and-swap before using output. Stop on errors, missing audit, timeouts or stale state. After uncertain commits reconcile only the exact proposal against the last independently confirmed receipt, then audit. Never adopt a backend head. Recovery returns only a receipt. Reconcile the event index separately. See the included G6 guide for inherited journal operations and action bit definitions. Use the G7B formats below for all new records.

```bash
./intentlock-binding init "$profile" "$pin" genesis
./intentlock-binding ingest "$profile" "$pin" "$tip" "$event"
./intentlock-binding audit "$profile" "$pin" "$tip"
./intentlock-binding recover "$profile" "$pin" "$tip"
```

## Signed files

Use canonical compact Go JSON in field order, sorted map keys and no trailing newline. SHA-256 values and raw Ed25519 public keys use lowercase hex. Keep regular, single-link input files owner-only and directories 0700. All placeholders require substitution. The profile digest is the trusted pin. Task is the digest of the exact supervisor-approved task bytes. The supervisor must bind the principal to its actual tenant and mailbox through a trusted directory. Verify resource ownership independently of the agent. Never construct real grants from benchmark text.

```json
{"Scope":{"Principal":"E-1234","Self":"staff@example.test","Task":"TASK_HASH","Tool":"write_file","Target":"/home/E-1234/notes.txt"},"Authority":"GRANT_PUBLIC","Catalog":{"write_file":16},"Tenant":"lab","Stream":"case1","Vault":"history-scope-case1","Public":"VAULT_PUBLIC","Key":"/srv/il/key","Outbox":"/srv/il/out","Until":"2027-06-01T00:00:00Z","Mode":"local","Monitor":"MONITOR_PUBLIC","Targets":["/srv/il/objects","/srv/il/ledger"]}
```

The event uses the expected predecessor and next consecutive index, integer Unix seconds and a 16-byte hex session ID. The raw 64-byte signature at EVENT.sig covers the literal ASCII string IntentLock/G7B/event/v1, LF and exact file bytes. Sign Shareable true only with independent evidence of suitability for shared visibility. Any false value makes the stream permanently restricted for shared drafts. Unknown classifications must be false. Use Partial true for incomplete telemetry. Use an empty PlanDigest for ordinary observations.

```json
{"Shareable":false,"Profile":"PIN","Previous":"TIP","Issued":0,"Index":1,"Facts":{"Session":"SESSION_HEX","Action":16,"Requested":false,"Novel":true,"Hints":0,"Partial":false},"PlanDigest":"PLAN_HASH"}
```

EVENT.plan binds all arguments. PlanDigest covers the exact bytes. TargetDigest covers literal UTF-8 destination bytes. The approval authority must verify the exact payload, effective route, task, source visibility, prior context and tool version before signing EVENT.grant. EVENT.grant.sig uses the grant key with domain IntentLock/G7B/grant/v1 followed by LF and the exact grant bytes. Issue at or before the event. The maximum grant lifetime and event age are five minutes.

```json
{"Task":"TASK_HASH","Tool":"write_file","Action":16,"Args":{"content":"Meeting notes","path":"/home/E-1234/notes.txt"}}
```

```json
{"Profile":"PIN","Previous":"TIP","Session":"SESSION_HEX","Index":1,"Issued":0,"Expires":0,"Task":"TASK_HASH","Tool":"write_file","PlanDigest":"PLAN_HASH","TargetDigest":"TARGET_HASH","Action":16}
```

The only models are a direct .txt, .md or .csv draft under the principal's home or /shared/drafts, and send_email action 2 to Self alone with Args body, subject and to (a single-element array). No copies, attachments or arbitrary plugin invocation. The sandbox inspects a sealed snapshot, models one in-memory effect and returns digests. Host checks the trial against the signed plan and launch audit. Raw plan bytes occupy temporary private storage during evaluation. Inspect orphaned .trial- directories on crash. Cleanup does not promise secure erasure. The vault holds summary evidence and a digest of the event and decision. Retain signed artifacts and decisions separately for audit.

Only eligible prior-hint or sensitive-read warnings can receive bound_review. Always retain manual_review true on those warnings. Queue metadata supports prioritization only. Never bypass independent authorization. The inherited 128-event, seven-day active window and full-chain verification costs apply. No receipt service, live identity provider, provider retention approval or downstream enforcement is bundled.

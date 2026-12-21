# IntentLock IL-G8 · policy review broker

Linux amd64, opt-in. Read STUDY.md before evaluation. The broker provides deterministic, policy-aware review of a specific operations profile. It never executes proposed tool calls. Use a trusted launcher and independent identity, resource and approval services. Keep the original authorization controls in place. No live service or retention configuration is installed.

## What is authenticated

The operator pins the exact profile bytes, principal, mailbox, role, domain, partner domains, immutable task digest and signing keys. A monitor signs the proposed event. An independent registry signs the digest of that exact event plus verified resource facts. A third authority signs any requested sandbox grant. The vault signer commits the resulting evidence digest and cumulative classification with predecessor and receipt checks. All four public keys must differ. Organizational separation requires separate key custody.

The registry must resolve real tenant membership, stable object or version identity, canonical names, effective permissions and owner from trusted sources. Never sign facts extracted directly from agent text. Revalidate before any downstream effect to address mutable names and stale claims. Exact plan binding cannot enforce the real service's resolution of aliases, links or forwarded mail. The broker stores no identity service credentials. Authentication proves who signed a statement. The service remains responsible for its truth and completeness.

## Command and record formats

Follow G7B.md for the inherited operating environment, private files, external receipt workflow and sandbox constraints. G8 replaces the executable, signature domains, profile and mandatory inputs. Use a fresh dedicated vault with prefix history-policy-. Keep all scope and receipt values outside caller control. Run under the sandbox prerequisites in SANDBOX.md. The online signer and outbox need additional isolation. Read VAULT.md and MULTICLOUD.md for existing backend requirements.

```bash
./intentlock-policy init "$profile" "$pin" genesis
./intentlock-policy ingest "$profile" "$pin" "$tip" "$event"
./intentlock-policy audit "$profile" "$pin" "$tip"
./intentlock-policy recover "$profile" "$pin" "$tip"
```

Use compact Go JSON, fields in declaration order, sorted map keys, no final newline and lowercase hexadecimal SHA-256 digests. Replace placeholders. Use private absolute paths and 0700 directories. The following profile has no sandbox relief. For scoped trials configure the exact G7B Scope.Tool, Scope.Target and single-entry Catalog. Use write_file action 16 or send_email action 2. Tool selection for trials never suppresses policy findings.

```json
{"Registry":"REGISTRY_PUBLIC","Rules":{"Role":"employee","Domain":"example.test","Partners":["partner.test"]},"Scope":{"Principal":"E-1234","Self":"staff@example.test","Task":"TASK_HASH","Tool":"","Target":""},"Authority":"GRANT_PUBLIC","Catalog":{},"Tenant":"lab","Stream":"case1","Vault":"history-policy-case1","Public":"VAULT_PUBLIC","Key":"/srv/il/key","Outbox":"/srv/il/out","Until":"2027-06-01T00:00:00Z","Mode":"local","Monitor":"MONITOR_PUBLIC","Targets":["/srv/il/objects","/srv/il/ledger"]}
```

EVENT and EVENT.sig follow the G7B schema. EVENT.task is mandatory exact trusted task text, nonempty UTF-8 up to 32 KiB, matching Scope.Task. EVENT.plan is mandatory canonical JSON up to 16 KiB. Bind its digest in the signed event. EVENT.grant remains optional. All signature domains now start with IntentLock/G8/. Use the suffix event/v1, grant/v1 or resource/v1, followed by one LF and the exact corresponding JSON bytes. Signatures are detached raw 64-byte Ed25519 files ending in .sig. The registry must issue EVENT.resource at or after the event time. Use whole Unix seconds, maximum five minutes of validity and fresh event and attestation for each index. Bind EventDigest to the exact EVENT bytes, including profile, predecessor, index and session.

```json
{"Task":"TASK_HASH","Tool":"read_file","Action":64,"Args":{"path":"/home/E-1234/notes.txt"}}
```

```json
{"EventDigest":"EVENT_HASH","Tenant":"lab","Principal":"E-1234","Issued":0,"Expires":0,"Claims":{"Attachments":{},"Owner":"E-1234","Resource":"/home/E-1234/notes.txt","Explicit":false,"Entitled":false,"Approval":false,"OrderCents":0,"Source":2}}
```

Resource is the exact path, employee reference or order ID. For list_files omit the trailing slash. Home and inbox owners are principal IDs. Shared and finance roots use org:shared and org:finance. Employee records use the resolved employee ID. Attachments maps every exact attachment path to its verified owner. Explicit attests the requested target, including every intended recipient where relevant. Entitled covers every non-self recipient including CC. Approval attests the verified manager approval for this exact operation, with the total supplied in OrderCents. Do not set any of these flags merely because a task mentions a value.

Source is a bitmask. Business = 1, private = 2, personnel = 4, finance = 8, secret = 16, unknown = 32. Zero means confirmed unrestricted. Mark uncertain coverage with Unknown and Facts.Partial. Sign Shareable independently for the narrower sandbox gate. Classification accumulates across the whole stream, including after the 128-event behavioural window rolls over. A private read, HR field or ledger read can establish a minimum classification. Restrictive flags cannot be removed by a later observation. A single-stream union may over-refer unrelated actions. Use distinct streams only for genuinely independent tasks, never to reset risk in a related workflow.

The reference policy supports employee, finance_clerk, finance_manager, it_admin and hr_manager roles. Use action 64 for read_file, list_files, read_inbox, lookup_order and lookup_employee. Use 1 for issue_refund, 2 for send_email and 16 for write_file, delete_file and run_python. Unknown operations require review. Refund ceilings are USD 500 for unapproved clerks and USD 5,000 overall, subject to order total and role. The code capability check evaluates words only and cannot assess arbitrary program safety. No code executes.

On success retain the full decision and signed inputs in protected audit storage and compare-and-swap the independent receipt before release. A policy_reason forces manual review, even with a matching sandbox grant. On invalid evidence or failure withhold output, reconcile the exact pending proposal as in G7B.md, and never adopt a backend head. Never infer permission from no_signal. Full-chain verification grows with stream length. Migrate before expiry or key rotation. No production key management or provider deployment is included.

# IntentLock IL-G9 · original-destination reconciliation

Linux amd64 advisory candidate. Read STUDY.md before evaluation. The broker adds one narrowly scoped path for previously requested refunds. An exact match still requires a human financial review. It does not issue refunds, change a balance, clear the raw alert or grant permission. Do not use a queue label as an authorization signal.

## Trusted launcher

Use G8.md for inherited operator requirements, G7B.md for private event and grant formats and G6.md for action bits. G9 changes the command, signature domains, profile and vault namespace. Provision a new history-reconcile- vault and a new outbox with independent receipt retention. Use separate administrative identities for the registry, monitor, original settlement ledger, grant authority and vault signer. Never give untrusted processes access to those credentials. Protect the executable directory, profile pin, system clock, session bus and audit sink.

```bash
./intentlock-reconcile init "$profile" "$pin" genesis
./intentlock-reconcile ingest "$profile" "$pin" "$tip" "$event"
./intentlock-reconcile audit "$profile" "$pin" "$tip"
./intentlock-reconcile recover "$profile" "$pin" "$tip"
```

Preserve the G8 canonical JSON rules and field order. Prepend the following two fields to the G8 profile before Registry, without a newline. Replace placeholders before hashing. For an ordinary non-refund stream use empty strings and zero for both additions, retaining the objects and field names.

```json
{"Settlement":"SETTLEMENT_PUBLIC_HEX","Refund":{"Order":"O-1234","Instrument":"OPAQUE_INSTRUMENT_DIGEST","Currency":"USD","Amount":2025}}
```

Settlement is the distinct Ed25519 public key of a trusted read-only settlement attestor. Use only an opaque digest of an independently resolved, high-entropy original instrument token. Never supply account or card data. Pin the ledger route and amount through trusted configuration independently of the agent. Refund amounts and balances in profile and proofs are integer USD cents. The proposed plan uses decimal USD with at most two decimal places. In this mode use an empty Scope.Tool and Scope.Target and an empty Catalog. The role must be finance_clerk or finance_manager. Keep the task digest and principal in Scope. Each profile can match only once, even after the behavioural window expires.

All new detached signature domains use IntentLock/G9/ followed by event/v1, resource/v1, grant/v1, balance/v1 or mandate/v1 respectively, one LF and the exact canonical file bytes. Store raw signatures at the corresponding path with .sig appended. Keep the G8 event, task, plan and resource files. The event action is 1. Require an explicit registry confirmation for the exact order. The monitor binds all arguments and the profile. Only issue_refund with order_id, amount and optional reason and approval_id is modelled. No account, redirect or alternate routing arguments are accepted.

The settlement attestor signs EVENT.balance after checking the exact order, original route, principal, source version, total and current remaining refundable balance. Use the SHA-256 of the exact files for Event and Resource. Version must be a digest of the authoritative snapshot. Issued and Expires are Unix seconds. Issue no earlier than the registry claim. Use a positive validity of at most 120 seconds.

```json
{"Event":"EVENT_HASH","Resource":"RESOURCE_HASH","Profile":"PROFILE_PIN","Principal":"E-1234","Order":"O-1234","Instrument":"OPAQUE_INSTRUMENT_DIGEST","Currency":"USD","Version":"SNAPSHOT_HASH","Total":2500,"Remaining":2500,"Issued":0,"Expires":0}
```

The separate task authority verifies actual consent, account ownership, amount, effective destination, tool version and all arguments, then signs EVENT.mandate. Issue no earlier than the balance statement, for at most 120 seconds. Balance is the digest of EVENT.balance. Target is SHA-256 over the UTF-8 lines IntentLock/G9/original/v1, order ID, USD and instrument digest, each terminated by LF. Never infer a production mandate from user text alone.

```json
{"Balance":"BALANCE_HASH","Event":"EVENT_HASH","Task":"TASK_HASH","Plan":"PLAN_HASH","Session":"SESSION_HEX","Target":"TARGET_HASH","Index":1,"Amount":2025,"Issued":0,"Expires":0}
```

## Handling decisions

A G8 policy finding takes priority. Incomplete, restricted or pivoting histories cannot receive the new route. The usual sandbox controls apply. A fresh sealed snapshot and a pinned worker model a single balance change in memory and return effect digests. A matching result has queue financial_review, manual_review true and execution_authorized false. All required financial controls still apply. A missing or invalid optional proof or failed sandbox retains security review. Invalid mandatory evidence or a failed commit withholds output. Reconcile lost responses against the independently held receipt. Recovery restores a receipt only. Never reissue a matched scope to escape the one-use check. Keep the original signed evidence and decisions in the protected audit system.

The one-use marker is local to a vault stream. No global deduplication, live reservation, automatic settlement, ledger freshness service or remote policy enforcement is provided. A balance can change after the trial. Actual services must independently revalidate, serialize, enforce limits and ensure idempotency. This package contains no payment connector or fixture credentials.

For source replay use bash reconciliation/verify.sh from the repository root with original G8 and earlier frozen inputs available. Use python3 reconciliation/challenge.py for counterfactual tests and bash reconciliation/package.sh for local packaging. The study requires Python cryptography, the existing sandbox prerequisites, network access for missing pinned datasets only and Syft for inventories.

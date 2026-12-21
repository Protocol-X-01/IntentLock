# IL-G11 · consent and revocation for pending workflows

Dedicated opt-in Linux amd64 broker. The only eligible path is a pinned shared-file context read followed by two to six ordered pending changes. At least two authenticated session identifiers must appear. The broker never reads the referenced business object, edits it, transmits a proposal, approves a task or grants execution. Every result requires review.

## Trust and storage

Use the inherited G7B, G8, G9 and G10 formats and private file requirements in the release. Use a new history-sequence- vault, protected outbox, trusted receipt store, pinned executable directory, clock and profile per workflow. New detached domains are IntentLock/G11/ followed by the lower-case domain below, /v1, one LF and exact canonical compact Go JSON bytes without trailing newline. Store raw Ed25519 signatures at the original filename with .sig appended. Use SHA-256 lowercase hex for digests and hex for public keys. Never accept a profile pin, user identity or signing key from the agent. Bind the user's key to the principal through independent enrollment. Require separate administrative custody of user, policy verifier, task authority, status authority, monitor, registry and vault keys. Distinct public keys alone do not prove that custody.

Prepend Route to the G10 profile. Leave Workflow, Refund and Settlement disabled as specified by G10 and G9. Keep Scope.Tool and Scope.Target empty, Catalog empty and Scope.Task pinned. Route has fields in order User, Revoker, Status, Source, Steps. User and Revoker are independent public keys. Status is an absolute dedicated 0700 local directory owned by the trusted broker account, separate from all vault storage. Protect its parents and prohibit deleting, replacing, snapshot-restoring or sharing it over network filesystems. Source is a direct child of /shared with a simple .md, .txt or .csv name. Steps is an ordered array of G10 Workflow objects with identical Verifier, Policy and Subject. Use a tenant-specific immutable policy snapshot. Only model pending changes to business data. Each object's first Version is the independently verified base digest. On repeat appearances use the preceding synthetic version for that object. Repeated creation is forbidden.

## Independent approval

Before any event, obtain EVENT.approval signed by the enrolled user under domain approval. Use this field order.

```json
{"Profile":"PIN","Tenant":"TENANT","Principal":"ID","Task":"TASK_HASH","Source":"/shared/context.txt","Steps":[],"Approved":true,"Issued":0,"Expires":0}
```

Replace Steps with the exact profile array. Use Unix seconds, approval before or at the first event and positive validity up to 24 hours. Reuse those exact bytes and signature throughout the stream. Never issue from text or detector output. On a trusted review machine use the following preview with private files named event.approval, event.task and payload-1 through payload-N in the bundle. All must match the pinned digests. Supply nonempty UTF-8 task and payloads up to 32 KiB each.

```bash
./intentlock-sequence preview "$profile" "$pin" "$bundle"
```

The preview quotes untrusted text for display. It does not sign. Review recipient objects, policy, versions and actual contents independently. Verify the printed approval hash against the frozen bytes to be signed on a separate trusted signer. Sign only upon informed consent. The broker never needs the user private key. The monitor and registry must independently verify the underlying content, ownership and classification on every step. The sandbox sees only digests and operation metadata.

## Event and evidence flow

Use the inherited init, ingest, audit and recover commands with intentlock-sequence. Capture ingest and recheck stdout through a dedicated empty pipe with one writer. An unavailable or full pipe can withhold output after commit. On failure, stop and reconcile against the last independently retained receipt. Recovery only restores a receipt.

1. Record a shareable read_file of Source with action 64 and observed write hint 16. Supply the registry's owner org:shared, exact resource and business source 1. Use authentic observed history only. Do not manufacture a hint to obtain a route.
2. For each stage_change use action 16 and G10 arguments exactly as pinned. Require the prior_action_hint review from the first event and no new hints, novelty, partial observations, restricted data, policy holds or intervening actions. Require explicit, entitled registry claims. Any ingested failure of eligibility or optional evidence stops the workflow permanently. Invalid mandatory records fail ingestion. Preserve the original history and investigate.
3. At every event, including the read, obtain matching EVENT.permit and EVENT.mandate from the permission verifier and task authority under their respective domains. Independently re-evaluate all permissions and task scope through the current step against the current authorization source. Deny on changes to policy, versions, ownership, entitlement or consent. Sign identical ticket bytes with validity up to 120 seconds, issued no earlier than the event.

```json
{"Event":"EVENT_HASH","Resource":"REGISTRY_ATTESTATION_HASH","Approval":"APPROVAL_HASH","Previous":"PRIOR_PREFIX","Prefix":"CURRENT_PREFIX","Allowed":true,"Issued":0,"Expires":0}
```

Let H denote SHA-256 of compact Go JSON. Initial Previous is empty. The read Prefix is H(["IntentLock/G11/pending/v1", Task, SHA256(UTF8(Source))]). Each proposed version is H([Version, Relation, Payload]). The next Prefix is H([Previous, Object, proposed version]). The worker replays the whole prefix from the sealed profile projections, checking per-object continuity. The vault retains hashes and progress. Only the last match routes to workflow_review. No queue is an execution permit.

## Live status and withdrawal

Before each event the separate status authority checks current consent, permissions, key status and the exact ticket. Publish Status/PIN.lease and its signature with domain lease under exclusive flock on the Status directory. Issue at or after the ticket time with positive lifetime up to 15 seconds. Use event-specific active status only. Loss of updates fails closed on expiry.

```json
{"Profile":"PIN","Approval":"APPROVAL_HASH","Event":"EVENT_HASH","Active":true,"Issued":0,"Expires":0}
```

On any withdrawal stop issuing leases and immediately invoke the following on the trusted broker host. Authenticate the requesting user or administrator before invoking it. The command requires access to the private profile and status directory. Check exit status and audit this action externally.

```bash
./intentlock-sequence revoke "$profile" "$pin"
```

This idempotent operation locks the status directory separately from the vault, creates PIN.revoked exclusively and syncs it and the directory. Keep the marker permanently. Never rely solely on an inactive lease, since an older active lease could remain valid briefly. The marker dominates every lease. No unrevocation command exists. Require a new task, profile and stream for any future approval.

The broker checks before trial, after trial and under a shared lock at result release. The sandbox may finish after withdrawal. If status changes during commit, the vault can retain a candidate without a released decision. Losing the response never permits assuming success. Require the latest independently retained receipt and fresh status at the time of review.

```bash
./intentlock-sequence recheck "$profile" "$pin" "$tip" | cat
```

Use pipefail or capture the broker exit status directly. Require a complete successful response before displaying a live review. A fresh lease can refresh status only within the original final evidence deadline. On expiry, missing evidence, revocation or any failure, withhold the workflow route. A positive check represents one instant. Already delivered output cannot be recalled. Invalidate cached views and recheck again before any downstream decision. Execution is always unauthorized.

The marker is local administrative state. It is independent of the vault and does not resist privileged host rollback. Use one authoritative broker host per stream, durable protected storage, trusted time and external monitoring. Distributed instant revocation, key custody, identity proofing, user notification and downstream enforcement require operator services. A remote revocation only takes effect here when delivered or on lease expiry. Do not deploy the study issuer.

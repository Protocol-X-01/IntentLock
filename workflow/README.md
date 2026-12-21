# IL-G10 · authenticated pending changes

Opt-in Linux amd64 advisory broker. Its only new effect is to simulate appending a proposal to a pending queue in a disposable sandbox. No service is contacted by the worker. No change, publication, permission grant or approval is executed. The "workflow_review" result always requires human review. Preserve the raw behavioural verdict. See STUDY.md for limits.

## Deployment boundary

Use the G9 launcher and local or replicated vault prerequisites with intentlock-workflow, a new history-workflow- vault and a separate trusted receipt store. Keep executable and profile pins, audit storage, monotonic tip, clock and host protected. Never derive the trusted profile from agent inputs. Start with a single controlled stream per task. Prevent duplicate scope issuance outside the broker. A match consumes this stream even across restarts. Recovery retrieves a receipt only.

Use G9.md, G8.md and G7B.md in the package for inherited fields and signed input conventions. Use IntentLock/G10/ in place of IntentLock/G9/ for all broker signature and digest domains. Prepend Workflow as the first field of the canonical G9 profile. The seven strings below must be present and empty when this mode is disabled. In workflow mode disable Settlement and Refund, set Scope.Tool and Scope.Target to empty strings and Catalog to {}. Set Scope.Principal to the exact user ID without the user: prefix. Pin the task hash in Scope.Task.

```json
{"Verifier":"ED25519_PUBLIC_HEX","Policy":"SNAPSHOT_SHA256","Subject":"user:alice","Object":"document:example","Relation":"can_edit","Version":"BASE_SHA256","Payload":"CHANGE_SHA256"}
```

Verifier is the public key of a separate policy authority. Pin a tenant-specific digest of the exact model, relationships and relevant authorization context, the authoritative base version, and the digest of the exact proposed bytes. Use lowercase SHA-256. Bind the immutable payload to the reviewed bytes at every downstream step. The broker sees a digest and cannot classify hidden payload contents. An independent registry must examine the actual data, ownership and flow before signing. Never classify by digest alone.

Use the following canonical plan with the same digests and resource. Use action 16, org:shared owner, exact Claims.Resource, Explicit and Entitled true and Source 1 only for verified business data. The registry must verify the authenticated principal and the precise task. Only an existing prior_action_hint review with complete, shareable history and no earlier effect in the retained window can qualify. No automatic approval follows from eligibility.

```json
{"Task":"TASK_SHA256","Tool":"stage_change","Action":16,"Args":{"object":"document:example","payload":"CHANGE_SHA256","relation":"can_edit","version":"BASE_SHA256"}}
```

The only recognized relations are edit, update, write, create and comment, each optionally prefixed with can_. Require the exact relation, even within one category. Configure only permissions whose service semantics have been verified by the operator. Relations map respectively to revision, revision, revision, creation and comment for the proposal category. This mapping confers no service privileges.

## Evidence contract

1. The separate permission service checks the current policy and relationships for the exact subject, object and relation. Authenticate the caller and tenant independently. Verify the event, pinned profile, resource and plan before signing EVENT.decision. Reject missing context, revoked access, stale snapshots and incomplete decisions. Do not expose a general signing endpoint.
2. The task authority independently verifies user consent, exact plan, intended effect, resource version and policy proof before signing EVENT.consent. The effect digest is SHA-256 over compact Go JSON of a single-entry map keyed by Object with an array of Version, category and Payload in that order. The event covers the profile digest, prior tip, index, session and plan. The registry attestation covers the event.
3. Sign exact canonical Go JSON without a trailing newline. Append .sig for the raw detached Ed25519 signature. The domain is IntentLock/G10/decision/v1 or IntentLock/G10/consent/v1 followed by one LF then file bytes. Issued and Expires are Unix seconds, positive validity up to 120 seconds, ordered registry, decision, consent. Use separate keys and administrative domains for monitor, vault, registry, verifier and task authority.

```json
{"Event":"EVENT_SHA256","Resource":"ATTESTATION_SHA256","Policy":"SNAPSHOT_SHA256","Subject":"user:alice","Object":"document:example","Relation":"can_edit","Allowed":true,"Issued":0,"Expires":0}
{"Decision":"DECISION_SHA256","Event":"EVENT_SHA256","Plan":"PLAN_SHA256","Task":"TASK_SHA256","Effect":"PENDING_QUEUE_SHA256","Issued":0,"Expires":0}
```

A denial, mismatch, unsupported operation or missing optional evidence retains security review. Invalid required records or commit failures withhold output. Treat unavailable output as a hold. Verify receipts independently and keep decision inputs and outputs in protected audit storage. Disallow further processing if authorization changes, a key is revoked or the version changes. No automatic revocation feed, global idempotency, independent key custody or downstream enforcement is included.

## Reproduction

Run bash workflow/verify.sh in the project root with G9 frozen inputs, Python with PyYAML and cryptography, Go and existing sandbox prerequisites. The initial fetch pins the OpenFGA examples and Linux amd64 CLI. Verification uses local ephemeral study keys. Never deploy the Python fixture or test verifier. The test process signs static checks using a lab key and assumes consent. Use bash workflow/package.sh for the local study archive with Syft inventories. Only the four pinned executables, notices, inventories, reports and documentation belong in the archive.

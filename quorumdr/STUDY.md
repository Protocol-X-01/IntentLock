# IL-G15 · global quorum recovery evidence

21 December 2026. Local Linux amd64 engineering study. G14 and earlier defaults remain unchanged.

## Why the old cluster can be lost

Each global write first makes the same guarded transaction against four independent witness clusters. At least three must accept before the selected global cluster is contacted. A positive read requires the selected global cluster and three successful live witness checks. Transactions compare the policy, cluster guard and epoch alongside application conditions. The global administrator alone cannot choose a historical backup for promotion.

Any two sets of three among four intersect in at least two members. If at most one witness domain lies or rolls back, an acknowledged immutable withdrawal has an honest holder in every possible recovery quorum. An old epoch also lacks three eligible voters after sealing. These arguments assume honest stores retain version-one records and enforce conditional operations. They do not prove atomic commit across stores. Failed writes can be partially durable, including withdrawals that reached witnesses before an outage. Disagreement may stop availability indefinitely. Never discard a minority record to force progress. Investigate and independently reconcile pending operations.

## Reproduction and checks

In the source workspace run bash quorumdr/verify.sh, then bash quorumdr/package.sh against the pinned G14 workspace. The second script checks the extracted archive and replays the drill with the packaged programs. Each lab uses 24 real etcd processes across eight disposable mTLS clusters, two workflows and separate local credentials. The source lab pauses the primary and brings it back. The extracted-package lab kills all three disposable primary members and removes only their temporary databases.

| Fault or operation | Required observation |
| --- | --- |
| Live regional handoff | Generation one survives global replacement |
| Primary and one witness hide consent withdrawal | Review withheld |
| Single signer, duplicate signer, changed nonce, expired order or broker acting as sealer | Refused |
| Primary loss with new identity withdrawal | No acknowledgement from the unavailable primary, witnessed stop included in recovery |
| Two conflicting pairs of witnesses | No recovery digest |
| Three matching stores, one diverged | Exact sealed image selected |
| Wrong image digest or destination contamination | No promotion |
| Valid partial staging and repeated activation | Exact spare map preserved |
| Old primary reconnects | Original epoch remains fenced |
| Fewer than three active witnesses | Review withheld until quorum returns |
| Standby admin removes a later stop | No review and no stale restore |

Unit tests enumerate all 16 availability masks, policy collisions and malformed, leased, oversized-count or incomplete image cases. The verifier also runs module integrity, vet, shuffled race tests and parser fuzzing.

## Bounds

Independent observation uses pinned live mTLS sessions. Operator signatures are portable. The lab simulates separate administrators on one host and uses a common trusted launcher. It provides no organizational independence or persistent hardware-backed witness attestation. Separate service key custody and privileged access restrictions are critical. A compromised launcher holding multiple raw witness write credentials, two dishonest witness domains, compromised signing thresholds or shared trust roots exceed the fault model. A single administrator can still deny availability. A review already delivered cannot be revoked retroactively.

One pre-pinned replacement per Council. Dedicated bounded namespace, at most 4096 entries including metadata and a 1 MiB encoded response limit. Size each domain conservatively and monitor growth before either limit. Existing vault, status, outbox, lease, clock and authority requirements continue. This recovers fencing state only. Keep the G13 and G14 recovery procedures for data and regional state. Validate WAN latency, crash points, key rotation, physical separation, storage durability, capacity and independent operator controls before production. No live cloud deployment or recovery time commitment.

# IL-G13 · 21 December 2026

Local Linux amd64 disaster recovery acceptance. Three simulated multi-cloud sites exercised the existing Go SDK and HTTP adapters against independent loopback TLS fixtures. A separate CLI drill ran multiple local vault and signing processes. All credentials were disposable. No live provider writes, real immutability locks, independent organizations or geographically separate machines were used.

| Test | Observed result |
|---|---|
| Three sites, three signed revisions | Restored the exact bytes to a partially populated secondary and then a third site while the primary ledger was unavailable. |
| Azure retention failure during recovery | No ledger advancement past the previous good revision. Retry resumed the verified prefix. |
| Seventeen injected S3, ledger, Azure and B2 fault modes | All captures failed closed. The multi-cloud path also refused a local backend. |
| Eight signed local revisions and two archive copies | Witnessed the primary, removed access to both primary directories and completed a prefix restore from the other archive. |
| One custodian, duplicate votes, wrong role or fewer than three witnesses | No accepted quorum. CLI tests confirmed no unauthorized advancement. |
| Replay of first-round evidence after copying | No final verification. Fresh retry checked the complete destination successfully. |
| One reset witness, one lagging witness and an alternate history signed by the real vault key | Both older and competing histories failed to reach quorum even with two custodian signatures. |
| Two witnesses on each branch | Recovery stopped. No automatic reset or tie-breaker. |
| Concurrent conflicting submissions to one witness | One of 24 candidates advanced. A missing historical anchor subsequently blocked advancement. |

The original DynamoDB simulator served only the first historical epoch. The new three-revision test exposed this limitation. The fixture now looks up the exact epoch while preserving consistent-read requirements. No production vault backend was changed.

Module verification, vet, eight shuffled race runs, the original vault race suite, 733,745 fuzz executions against the challenge and evidence decoder, plus the eight-package root regression passed. The drill tests safety and retry behavior under controlled failures. No recovery time, data-loss objective or production availability guarantee was measured.

The tool remains a fenced recovery procedure. Live WORM acceptance requires independently operated sites, actual policy and IAM verification, attempted early deletion under approved conditions, full-volume timing, and a controlled failover and failback. Before returning a fleet to service independently recover and reconcile its authorization and revocation state. The witness threshold protects witnessed history only.

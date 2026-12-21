# IL-G12 · 21 December 2026

Local Linux amd64 acceptance exercised three actual etcd v3.7.5 processes, separate data directories, authenticated TLS, certificate-based access control, two broker identities and separate administrator and signing credentials. The brokers alternated across nodes and checked the same pinned workflow with the G11 sandbox and local vault. The fixture used OpenSSL for independent signatures and the [OpenFGA custom roles example](https://github.com/openfga/sample-stores/tree/6802b4d859d2773eea72c2315b3a9f027a2893a0/stores/custom-roles) for edit and comment checks.

| Controlled test | Observed result |
|---|---|
| Twelve competing reservations | One winner. Duplicate admission and competing recovery failed. Identical recovery succeeded. |
| Stale tip and older recovery after the next slot | Both refused. |
| Swapped issuers, wrong bindings and invalid times | All twelve invalid proofs withheld review. Restoring valid evidence restored eligibility. |
| Broker withdrawal attempt, crossed administrator rights and unknown certificate | No unauthorized result. Both administrator roles successfully withdrew their own scopes. |
| Interrupted reservation with signed outbox | The same receipt recovered across two clients and audited on a third. |
| Withdrawal during sandbox preparation or after outbox publication | Neither released a result. Receipt recovery could not restore review. |
| One paused replica | The isolated endpoint timed out. The other two served a valid review and committed withdrawal. The resumed replica denied review. |
| TCP relays cut between all peers | All three checks withheld output. Withdrawal timed out. Retry succeeded after healing and every member denied review. |
| All three processes restarted on original disks | Withdrawal persisted with a fresh local lease. A new positive workflow succeeded. |

The pinned verification run passed module checks, vet, eight shuffled race runs and 461,701 fuzz executions for key construction. The integration race used the Go race detector. Faults were deliberately scheduled. No latency, throughput, false-positive or missed-threat rate is inferred.

All nodes, test identities and trust roots were operated by one lab harness on one physical host. The test uses separate processes and credentials with shared local vault paths. Consent and enrollment were simulated. It does not validate independent organizational key custody, cross-region replication, WAN timing, cloud WORM or resistance to privileged rollback. No production deployments or real-user transactions occurred. Review the operator guide before further evaluation.

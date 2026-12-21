# IL-G14 recovery evidence · 21 December 2026

Local Linux amd64 engineering candidate. Manual review only. The original broker and evaluator defaults remain unchanged.

## Tested boundary

The lab runs nine etcd members in three disposable clusters with independent cluster IDs and mTLS roots, separate client roles, local vault data and freshly generated signing keys. The fixture controls all credentials on one machine. Distinct cryptographic principals simulate separate operators. The lab reuses trusted launcher, status and outbox storage across transfers. Only the first transfer also exercises G13 restoration onto fresh storage.

| Exercise | Expected observation |
| --- | --- |
| Wrong broker certificate, wrong nonce, truncated receipt list, substituted authority signature, duplicate votes or only two votes | No usable handoff |
| Freeze twice, repeat activation, pause all three source region members | Identical retries succeed and B can recheck with a fresh B lease |
| Restore with separate G13 witness group | Recovered signed history matches the frozen tip |
| Fail back to A with a new generation | Both older generations, stale leases and a replayed activation are rejected |
| Pause every F member | Review withheld until quorum returns |
| Withdraw after signing and regional preparation, before successful global commit | Old certificate fails. A new certificate transfers the stop |
| Add identity denial during failback | Both regional stop keys persist and review remains withheld |
| Transfer after step one of three | Workflow continues across sessions |
| Alter the recovered genesis receipt in B | Recheck withholds review |

Go tests cover signature mutations, all 16 denial mask transitions, witness state persistence and parser fuzzing. The source workspace contains continuity/verify.sh for the race, vet, module integrity, fuzz and integration run. continuity/package.sh verifies archive contents and repeats the integration drill with extracted binaries and a separately provisioned pinned etcdctl.

## Safety assumptions and deployment gates

The last successful global comparison defines the decision instant. Region staging and F activation are separate transactions. Incomplete staging confers no authority. F serializes reservations, freezes and activation. Every subsequent positive check requires live regional and F reads, including the witnessed prefix. Already released decisions cannot be recalled. Keep the review consumer behind the same supervisor.

F and its write services are trusted. Loss of F quorum stops progress. Compromise or rollback of F, raw write credentials, launcher or witness storage can violate assumptions. This procedure recovers regional state while F survives. It cannot reconstruct a destroyed global ledger. A local stop must be escalated globally. Stale or lost external evidence, irreconcilable reservations and expired authorizations require manual investigation. The broker verifies the restored vault itself. The supervisor separately enforces the G13 recovery report.

Before production, independently review the protocol and privilege boundaries, isolate key custody and witness floors, test physical site separation and real immutable storage, exercise authority and status backup loss, measure WAN timing and clock skew, and establish recovery objectives and rotation procedures. No live cloud writes, independent operators, guaranteed recovery time or production acceptance are claimed.

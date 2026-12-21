# IL-G10 · 21 December 2026

The frozen advisory broker routed permitted edit proposals to mandatory workflow review in 23 held-out authorization models. All 144 denied proposals stayed in security review. No execution was authorized. Every proposal still required a person.

| Cohort | Allowed | Denied | G9 security holds | G10 workflow reviews | Denied cases rerouted |
|---|---:|---:|---:|---:|---:|
| File storage development | 5 | 1 | — | 5 | 0 |
| Other stores, held out | 172 | 144 | 316 | 172 | 0 |

**Interpretation.** This is evidence for reuse of one staging operation across different policy models. It does not measure real-world behavioural false positives or missed attacks. G9 classifies the new tool as unmodelled, confirmed by replaying its frozen policy on every held-out input. The new route consumes a signed authorization decision. Agreement with the source permissions tests integration and routing, with no independent prediction of intent. A legitimate permission can still be misused. There was no reduction in total human reviews. No previous G9 refund data contributed to the counts.

## Evidence and coverage

The [OpenFGA examples](https://github.com/openfga/sample-stores/tree/6802b4d859d2773eea72c2315b3a9f027a2893a0/stores) supply models, relationships and expected permissions. The study used the [OpenFGA CLI v0.9.0](https://github.com/openfga/cli/releases/tag/v0.9.0) in a separate local process with no inherited credentials. The study attestor generated its own ephemeral key, evaluated the stripped queries against the static snapshot and signed event-specific decisions. The parent knew the source labels but withheld them from the verifier and Go broker. Placeholder expectations were uniformly false. A second check with uniformly true placeholders independently reproduced all 316 permissions. Both checks use the same OpenFGA implementation. The broker received signed allows and signed denials. Prediction hashes were written before scoring. See PROTOCOL.md and freeze.sha256 for selection and pinned files.

Of 1,386 check assertions in 37 top-level held-out store files, 316 (22.8%) qualified. The other 1,070 comprise 1,000 out-of-scope relations, 56 overlays, two unsupported identities, seven duplicates and five assertions in an unsupported store. See audit.json and held.json for per-store accounting. Only 23 families contributed. All had an allowed example and 22 also had a denied example. There were 311 can_edit, four edit and one can_write checks. Creation and comment paths received synthetic positive controls only. Family means a separately authored sample store, without a guarantee of independent underlying policy patterns or novelty relative to every earlier IntentLock domain.

Every case used a fresh local vault, a preceding read with a write hint, a second session and a simulated pending business change. No personal, financial or underlying object data was processed. Tasks, resource classifications, versions, payloads and consent were constructed by the study. Model checks were real, evaluated against published examples. Signing roles shared one machine and administrative authority. These are not production approvals. The sandbox applied a pending change in memory, using the same implementation as the host and a separate Python effect calculation. No live object was edited.

## Validation limits

Eight shuffled race runs, module verification, vet and 1,123,926 fuzz executions passed locally. Nineteen altered or missing evidence and context controls, nine signed negative or inconsistent decisions, repeated use, worker loss and substitution all retained security review. Ten supported relation spellings passed sandbox controls. Inherited ownership, flow, refund, rollback, recovery and privacy checks passed.

Require separately operated consent and permission authorities, fresh revocation checks, payload inspection, cross-stream deduplication and longitudinal labelled workflows before considering live use. Keep this candidate opt-in. Never promote a queue result into an authorization.

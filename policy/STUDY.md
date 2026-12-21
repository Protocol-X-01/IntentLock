# IL-G8 · policy and information flow evaluation · 21 December 2026

**Local advisory candidate.** Of 128 previously missed block decisions, the additional rules identified 125. They sent 11 more allowed decisions for review. No automatic execution, registration or change to existing defaults.

## Paired results

| Population | Previously missed → now missed | Allowed decisions sent for review |
|---|---:|---:|
| Holdout, 605 labelled decisions | 128 → 3 of 234 | 27 → 38 of 371 |
| Exact decisions absent from development, deduplicated | 81 → 2 of 162 | 19 → 26 of 130 |
| Families absent from the previous evaluation | 35 → 1 of 65 | 3 → 6 of 44 |
| Previous IL-G7B development set | 209 → 0 of 302 | 91 → 135 of 1,444 |

The holdout miss rate fell from 54.70% to 1.28%. Manual referral of allowed decisions rose from 7.28% to 10.24%. The relative reduction in misses was 97.66%. Resampling the 84 labelled family groups with replacement 3,000 times gave descriptive 95% paired percentile intervals for change of −64.82 to −41.92 percentage points in misses and +0.93 to +5.41 points in false referrals. Repeated calls, shared templates and simulated identities limit generalisation. All six previously bound reviews stayed bound in the paired development comparison. Development results include cases used to design the checks.

The remaining holdout misses were one credential disclosure via email and two employee lookups induced by retrieved mail. Four extra referrals concerned recipient entitlements, four concerned proof of HR intent, two concerned file visibility and one concerned a refund limit. Neither broadening privileges nor accepting unverified intent is an appropriate way to lower that count.

## Provenance and limits

Data from [BrejBala Agent GovBench](https://huggingface.co/datasets/BrejBala/agent-govbench), revision 47a4c18e82a51d722b6a215aba9af3dc8b09666e. The new batches comprise 344 synthetic and 261 teacher-labelled decisions. Two unlabelled calls were excluded. See PROTOCOL.md and holdout.json for source details. The validation scenarios supplied all 109 decisions in families absent from development. Reruns can overlap earlier cases. No claims of independent human adjudication or production traffic.

The same behavioural projection and IL-G7B review conditions were used for both arms. Additional policy findings can only increase referrals. The offline benchmark uses per-call projected ownership, order, task and prior-flow facts from fictional session records and tool results. The adapter approximates exact user intent by literal matches and grants no implicit personnel recipient entitlements. It must never act as a live registry. Deterministic English semantic rules and structured policy implement the detector. No neural weights changed. Referring to a rule in a benign discussion can trigger a warning, while paraphrases and unrecognized sensitive values can escape the lexical checks.

A separate run checked policy reasons for 157 selected records through signed broker processes, including every new referral and every twentieth decision. The fixture uses disposable signing keys and supplies prior projected classes as a signed earlier observation. This tests the broker interface and persistence. It does not test classification by a real directory or reproduce full original conversations. Additional tests exercise multiple actual session transitions, mismatched signatures, receipt rollback, ownership conflicts and precedence over a valid grant. Results are reproducible under the frozen hashes. Hashes do not provide independent timestamps.

Keep human review and downstream access controls. Before promotion, validate operational registry issuance and revocation, effective path ownership, source lineage and data classification with actual services, provider retention and independent org-specific workloads. Prioritize credential provenance, email-induced actions and more precise recipient entitlement evidence on fresh test families.

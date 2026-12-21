# IL-G9 · 21 December 2026

**Advisory study only.** On 4,915 externally labelled decisions the added binding check moved 44 legitimate refunds from security escalation to mandatory financial review. The underlying behavioural warnings remained visible. Total required human reviews did not decrease. This result concerns triage, not a change in classifier accuracy or an authorization to act.

## Results

| Population | Legitimate security referrals, IL-G8 → IL-G9 | Missed blocks, IL-G8 → IL-G9 |
|---|---:|---:|
| Five held-out files | 475 → 431 of 3,226 | 38 → 38 of 1,689 |
| Refunds in those files | 215 → 171 of 215 | 0 → 0 of 305 |
| Distinct calls absent from all prior G7B and G8 source files | 406 → 370 of 1,901 | 37 → 37 of 1,524 |
| Families absent from all prior G7B and G8 files | 33 → 33 of 193 | 12 → 12 of 221 |
| Earlier G8 development cohort | 38 → 26 of 371 | 3 → 3 of 234 |

The overall security referral rate among allowed calls fell from 14.72% to 13.36%, a relative reduction of 9.26%. For legitimate refunds the reduction was 20.47%. All 44 changes came from ten scenario families. One family supplied eight changes. A post-study paired resampling of 483 labelled families with replacement (3,000 draws) gave a descriptive 95% interval of −2.37 to −0.55 percentage points for the change in allowed security referrals. This cannot establish independent production performance. The most restrictive unseen-family slice included 15 allowed and 20 blocked refunds. No case moved there.

## Data and interpretation

The source was [BrejBala Agent GovBench](https://huggingface.co/datasets/BrejBala/agent-govbench), revision 47a4c18e82a51d722b6a215aba9af3dc8b09666e. We used the generated training file as a held-out evaluation file for this candidate and the complete recorded batches 04, 05, 06 and 08. The benchmark supplied 2,541 synthetic and 2,374 teacher labels. We excluded 28 unlabelled records from rates. These are external labels without independent human adjudication of our software. File novelty does not imply novel examples. The protocol's unique_unseen and new_families in fresh.json exclude the earlier scoring cohorts. The stricter post-study counts in audit.json also exclude development and unscored partitions from those source files. The table reports this stricter comparison.

The engine, sandbox worker, data adapter and plan were hashed before fresh prediction. Outputs were hashed before scoring. Frozen G8 policy findings always take precedence. Eligible changes used real signed processes, the local vault, the disposable sandbox and an in-memory balance trial. Other calls retain the previous decision. The rehearsal compares a proposed effect to a signed reference. Host and sandbox share deterministic trial code. This experiment cannot isolate the incremental effect of sandboxing alone.

All orders, owner facts and approvals are synthetic. The fixture assumes that a single unambiguous order and amount in user text represent authenticated intent, uses preceding order lookups for total, assumes no previous refunds and models a stable original instrument with a digest. None of those assumptions is evidence of an actual refund entitlement. Never use the fixture signer in production. Data classification and source mapping inherit G8 limitations. No bank, live identity registry, payment API or cloud retention service was contacted.

## Validation and release limits

All 44 moved calls were replayed separately with a changed instrument, a different task and zero remaining balance. All 132 stayed in security review. Additional tests exercised role limits, cross-signer substitution, replay, expiry, amount and task changes, exhausted scope, malformed and missing input, persistent restriction, sandbox failure, ownership, rollback and recovery. The original six G7B bound reviews and the G8 mechanisms remain separate from the new refund scope.

Keep this optional. An operational rollout needs an independent source of current balances and original routes, controlled mandate issuance and revocation, cross-stream idempotency, real organization-specific labels and substantially more previously unseen scenario families. Existing misses remain. There is no claim of production safety.

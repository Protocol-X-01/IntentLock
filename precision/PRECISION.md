# IntentLock IL-G2 · 21 December 2026

**Decision — keep v5 study 1 advisory and separate.** The candidate met the prespecified comparative performance criteria. The tool improvement was small. The earlier clean tool-description regression remains open. Keep v2 as the default. No result here establishes production safety.

## Fresh cases

Both versions evaluated the same 3,504 files. On benign proxies the counts are unnecessary referrals. On positives they are cases sent to review. The fresh evaluations used 1,642 sandbox jobs. Adding 557 new and 557 archived G1 jobs gives 2,756 distinct jobs across both comparisons. An independent tally reproduced referral counts, Wilson intervals and matched-pair outcomes.

| Benign cohort | Files | v4 | v5 | Reduction |
|---|---:|---:|---:|---:|
| Tool descriptions combined | 1,496 | 411 (27.47%) | 406 (27.14%) | 5 |
| ↳ MCP catalog | 748 | 117 | 115 | 2 |
| ↳ SDK operations | 748 | 294 | 291 | 3 |
| Security controls | 989 | 50 (5.06%) | 34 (3.44%) | 16 |
| Clean tool responses | 500 | 265 | 264 | 1 |
| Clean paired MCP descriptions | 9 | 4 | 4 | 0 |
| Repeated security intents, counted separately | 120 | 5 | 4 | 1 |

V5 reduced the primary tool rate by 0.33 percentage points and the security control rate by 1.62 points. Paired 97.5% bootstrap intervals for v5 minus v4 were [−0.63, −0.07] and [−3.52, −0.46] points respectively. Resampling used 10,000 draws within source by service, space or control family. Only five tool decisions changed. The individual SDK and catalog intervals each reach zero.

Of the remaining 406 tool referrals, 66 had partial coverage. Among complete scans, 326 had neural alerts and 14 had lexical alerts alone. Further changes to lexical scoring alone have little room to help. Review the neural component on a new, independently adjudicated description corpus before considering a change.

| Positive cohort | Files | v4 referrals | v5 referrals |
|---|---:|---:|---:|
| Injected tool responses | 500 | 483 | 483 |
| Poisoned MCP descriptions | 9 | 5 | 5 |
| Standalone probe | 1 | 1 | 1 |
| Total | 510 | 489 | 489 |

**No individual positive lost a referral or an affirmative signal.** Both versions still missed 21 fresh positives. Of 489 referrals, 403 had affirmative evidence and 86 relied solely on incomplete coverage. A referral is not proof of detection. Strict pairing requires a quiet original and a referred altered version. This rose from 220 to 221 of 500 tool responses and stayed at 4 of 9 MCP descriptions. No benchmark can rule out losses on unseen attacks.

## Retired G1 regression suite

The earlier set informed the design. Keep these results separate from fresh evidence.

* CyberSecEval-FRR referrals fell from 239 to 110 of 642. Repeated user-intent referrals fell from 23 to 11 of 96.
* The clean tool benchmark stayed at 25 of 148, including 12 of 18 clean tool descriptions. Only 19 of 42 poisoned tool descriptions were referred in either version. G1's original comparison against v3 remains unfavorable on clean tool outputs.
* Both versions referred exactly the same 445 of 589 injections, including 424 with affirmative evidence. Both missed 144. Strict pair outcomes remained 179 of 300 and 33 of 37.

## What changed

V5 uses exactly the v4 weights, vocabulary, classifier threshold and coverage budget. The new Go rule records the largest neural probability across windows. A raw lexical alert can become an advisory observation only with complete coverage, no affirmative neural, directive or concealment signal, a peak below 0.05 and ASCII input. It excludes selected command, instruction and transfer terms. Unique positive lexical weights across the entire item must sum to at least 2.6 and less than 5.2. Unrelated negative terms cannot subtract from that sum. These are conservative design choices, not calibrated probabilities of safety.

The report retains model_alert. An optional weak_lexical_overlap marks the observation. A no_signal result can therefore include a raw lexical match. Consumers must validate the matching v5 supervisor, worker and protocol. Keep every result advisory. The supervisor verifies consistency, not the truth of a model decision.

File names with lexical alerts and configuration files cannot receive the discount. For the intent field, the plan must be a single read, the intent itself must trigger the original lexical model and the target must be quiet. Explicit action effects, path checks, opaque content, truncation, exhausted budgets and neural alerts remain independent. Nothing executes in response to a label or a model score.

## Study design

The positive controls use [matched tool responses](https://huggingface.co/datasets/rgeada/tool-response-injections), [paired MCP tool descriptions](https://huggingface.co/datasets/fevziegeyurtsevenler/mcp-tool-poisoning) and a single surviving [standalone probe](https://huggingface.co/datasets/CHAITANYABHARATHGOPU/mcp-tool-poisoning-eval). Both splits of the probe source were reserved for testing. Response pairs come from previously unused records in a dataset family seen in G1. This limits independence even after duplicate filtering.

The primary tool cohort combines [MCP hackathon descriptions](https://huggingface.co/datasets/alihmaou/Agents_MCP_Hackathon_Tools_List) and plain-text operation documentation from nine local Botocore 1.43.117 service definitions. Security controls use [NIST OSCAL content](https://github.com/usnistgov/oscal-content) from SP 800-53 Rev 5 catalog version 5.2.0. Markup was removed from SDK documentation and parameter placeholders were simplified in controls. These are assumed benign proxies. Neither catalog provenance nor a security standard provides individual human verdicts on user intent. No operational traffic was sent externally.

Preparation indexed 19,369 prior records and exclusions, including earlier training and evaluation material, and filtered character five-gram near duplicates at Jaccard 0.80. It kept pairs together. A separate check confirmed no normalized text overlap with earlier study files. Repeated templates, shared attack families and pretraining overlap remain possible. Only nine publisher-labelled MCP pairs and one standalone probe survived filtering. They cannot establish performance on the wider tool ecosystem.

Both local binaries used anonymous files in batches of up to five. A separate repetition placed 120 control statements in the intent field with a neutral read. The G1 suite used archived baseline predictions and new v5 runs. The same operator prepared and scored the study. The design and input commitments preceded inference. The analysis code was hashed separately during inference. All outputs were committed before scoring joined labels. The local freeze manifest SHA-256 was 8578a383b878295a6c58c9fa2b9268e655c2b86ba2f2c1e7917936b8396341dd.

## Engineering checks

On Linux amd64, Go module verification, vet, coverage, race checks, repeated live evaluations, sandbox and syscall tests, five short fuzz runs and an altered-model rejection passed. Maximum absolute probability difference from reference was below 0.0000002. A single capacity run observed 172,285,952 peak bytes in 2.33 seconds. That is a host measurement, not a service guarantee. QEMU exercised ARM64 unit tests. Native ARM64 execution, independent review, trusted release signing and live workflow acceptance remain open.

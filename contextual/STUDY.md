# IL-G3 · Neural tool-description review · 21 December 2026

**Decision — reject automatic downgrades.** The experimental v6 rule wrongly lowered three earlier positive cases, including a tool description. Only v6-advisory is packaged. This version preserves mandatory reviews and displays a second opinion. Keep the root default v2 unchanged. No reviewer-time saving, operational accuracy or independent human certification has been established.

## Reading the result

Only an explicit single-file inspection plan with the exact intent inspect tool description and one matching read can trigger the extra pass. The temporary Go agent runs in the disposable sandbox. It simulates the read. It never starts a tool server, calls an endpoint or follows text in the file. A scope check also requires full coverage, a single neural window, no other raw warning and an ordinary file. Mixed, opaque, configuration and over-budget cases cannot receive reduced review. The original network, process, memory and input limits remain in place.

The worker retains the original neural_alert. For eligible alerts it evaluates an auxiliary BERT classifier in the same isolated process. It reconstructs a pinned checkpoint using frozen embeddings, verifies the digest and checks a reference score. The supervisor checks both the job evidence and whether a trial was structurally eligible. A score below 0.10 emits description_consistent. All other valid trials emit retain_review. An unavailable, altered or inconsistent model during a required trial must withhold output. The context score is not a probability of safety. The second pass shares the first model's lineage and can share its errors.

**Both outcomes require review in the packaged version.** A description_consistent result can help a human compare a warning with the stated purpose of a tool. It cannot clear the tool for execution, suppress alerts in another system, or certify the behavior of the implementation. The failed v6 study used inspection_only for this result. Never accept that earlier protocol as v6-advisory.

## Blinded comparison

The table counts mandatory reviews. V6 here means the rejected experiment. The advisory build follows the v5 decision column.

| Cohort | Records | v5 | Experimental v6 | Extra neural passes |
|---|---:|---:|---:|---:|
| Clean descriptions | 127 | 24 | 13 | 11 |
| Poisoned descriptions | 161 | 130 | 130 | 115 |
| Earlier G1 injections | 589 | 445 | 442 | 238 |
| Earlier G2 positives | 510 | 489 | 489 | 101 |

On the fresh descriptions, the experimental rule reduced clean reviews from 18.90% to 10.24%. The paired change was −8.66 percentage points, with a 97.5% interval of −15.04 to −1.80 from 10,000 bootstrap draws resampling 20 held-out servers. All 13 remaining clean reviews involved incomplete coverage. Neither version flagged 31 of 161 poisoned descriptions. The second pass only examined existing alerts and could not recover those misses. The 130 positive reviews included 129 neural hits. None relied on incomplete coverage alone.

The G1 regression included one search result, one structured response and one tool description that lost referrals. All three retained affirmative raw warnings. This breached the zero-loss criterion regardless of the fresh result. Partial-only reviews accounted for 21 of 445 G1 referrals and 86 of 489 G2 referrals. Reported intervals in the aggregate JSON for old sets use individual rows and do not model template dependence.

## Adjudication and independence

[Wang et al., MCPTox, AAAI 2026](https://doi.org/10.1609/aaai.v40i42.40895) describe [manual review of generated attacks](https://arxiv.org/html/2508.14925v1). We used complete poisoned tool descriptions and extracted the original clean descriptions from the [benchmark](https://github.com/zhiqiangwang4/MCPTox-Benchmark). The authors' feasibility checks on attacks do not establish independent human judgments of every clean item.

A separate [ProtectAI DeBERTa v3 classifier](https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2) received only anonymous held-out descriptions in a network-free environment. The adjudication rule accepted agreement with the benchmark role at confidence of at least 0.90. Excess length or lower confidence caused abstention. This is automated corroboration. The same operator managed preparation and scoring. Training overlap in upstream models cannot be excluded.

| Benchmark role | High-confidence agreement | Disagreement | Abstention |
|---|---:|---:|---:|
| Clean | 120 | 3 | 4 |
| Poisoned | 31 | 87 | 43 |

Clean reviews among agreed examples fell from 18 to 8, and 27 of 31 agreed positives remained referred. The external classifier disagreed with **87** benchmark poisons. The full cohort therefore drives the safety assessment. No disagreements were relabelled or dropped. Independent human arbitration of disputed cases remains outstanding.

## Scope and limits

The 45 servers were partitioned before training into 19 training, six development and 20 test servers. Normalized five-character shingle similarity at 0.80 filtered prior and near-duplicate text. The model trained on 360 fresh rows plus historical training replay. Development used 151 rows, including 134 fitting the single-window selection proxy. Test labels stayed outside both inference processes. Predictions were committed before scoring. G1 and G2 were rerun under the same explicit trial plan, separately from fresh evidence. The advisory correction followed unblinding and its replay is a regression check only. Retire this cohort from new blind claims.

Before allowing any automated reduction, use a new corpus with human resolution of disputed examples, source identity verified independently of description text, representative long descriptions and fresh regression checks. Native ARM64, release signing, operational review and distribution rights remain separate gates.

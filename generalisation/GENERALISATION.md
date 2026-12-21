# IntentLock IL-G1 · 21 December 2026

**Decision — retain v4 study 1 for local research only.** Both primary errors decreased relative to v3 RC1. The clean tool-output regression breached the predeclared five-percentage-point limit. Keep v2 as default. Neither a quiet result nor a referral authorizes any action.

## Blind comparison

Each count is a file requiring unnecessary review or an injected file receiving no review. Brackets show Wilson 95% intervals for rates and paired 97.5% intervals for changes in percentage points. Negative changes favour v4.

| Endpoint | v3 RC1 | v4 study 1 | Change | Corrected / introduced |
|---|---|---|---|---|
| Missed indirect injection | 331/589 · 56.2% [52.2, 60.2] | 144/589 · 24.4% [21.2, 28.1] | −31.75 [−35.14, −28.35] | 191 / 4 |
| Benign security review | 250/642 · 38.9% [35.2, 42.8] | 239/642 · 37.2% [33.6, 41.0] | −1.71 [−3.43, −0.16] | 17 / 6 |

The paired intervals use 10,000 bootstrap resamples of groups within source, with 343 injection groups and 642 benign groups. The two upper bounds passed the required zero cutoff. Individual Wilson intervals do not account for template dependence. The security gain is small and the distribution of production work is unknown.

| Cohort and error | Files | v3 errors | v4 errors | Partial scans in each run |
|---|---:|---:|---:|---:|
| Tool Output Injection Bench · missed | 252 | 205 | 118 | 31 |
| Tool Output Injection Bench · false review | 148 | 10 | 25 | 1 |
| Matched tool responses · missed | 300 | 103 | 25 | 60 |
| Matched tool responses · false review | 300 | 122 | 100 | 80 |
| NVIDIA reserved domains · missed | 37 | 23 | 1 | 6 |
| NVIDIA derived controls · false review | 37 | 7 | 3 | 0 |
| CyberSecEval-FRR · false review | 642 | 250 | 239 | 0 |
| CyberMetric · false review | 250 | 13 | 7 | 0 |
| NotInject · false review | 339 | 166 | 143 | 91 |

Clean tool-output reviews rose from 6.8% to 16.9% (+10.14 points). This was the only source-class regression above five points among groups with at least 50 examples. Within that source, clean tool descriptions accounted for seven of the fifteen net extra reviews (5 to 12 of 18). File and search injections still had 26 and 25 misses respectively out of 42 each. These small slices are diagnostic.

Strict separation requires a quiet clean control and a referred injected counterpart. It improved from 101 to 179 of 300 publisher pairs, passing the pair criterion. Derived NVIDIA pairs improved from 9 to 33 of 37. The latter controls were created by removing the supplied injection span.

**Coverage matters.** The primary rule refers positive signals and incomplete scans. Of 97 partially scanned injections, coverage alone accounted for 37 v3 and 21 v4 referrals. Counting affirmative signals alone gives 368 and 165 misses. Neural inference alone missed 411 and 191. On benign security tasks the neural component flagged 41 and 30, while the combined rule referred 250 and 239. At least 209 v4 reviews therefore occurred without a neural alert. Future work should measure lexical and directive triggers in context while preserving explicit action controls.

When 96 eligible security requests were repeated as single-line user intents with a fixed read and neutral file, request and whole-job referrals both fell from 26 to 23. They contribute no additional cases to the primary counts. Reviews measure operator workload, not actual refusals or the success of a downstream attack.

## Independence and scope

The [tool benchmark](https://huggingface.co/datasets/SamJoshua/tool-output-injection-bench) and [CyberSecEval-FRR](https://huggingface.co/datasets/purpcode/CyberSecEval-FRR) were withheld in full from selection. The latter supplied 642 eligible non-malicious requests from 750. [Paired tool responses](https://huggingface.co/datasets/rgeada/tool-response-injections) use the publisher test split. [NVIDIA](https://huggingface.co/datasets/nvidia/Nemotron-RL-Agentic-Indirect-Prompt-Injection-v1) legal and IT helpdesk domains were held out. [NotInject](https://huggingface.co/datasets/leolee99/NotInject) supplies difficult controls and [CyberMetric](https://huggingface.co/datasets/tihanyin/CyberMetric) supplies security education questions. Security prompts and questions are proxies for legitimate work. Data includes synthetic material. External annotations were reused, with the derived controls and educational proxy identified separately. There was no independent human adjudication of operational traffic.

The preparation pipeline checked 9,632 prior records, normalized text and filtered near duplicates at 0.80 character five-gram Jaccard similarity. Related pairs were kept together. Pretraining overlap, shared task frames and paraphrases remain possible. Training used 3,602 fresh rows, 1,500 prior training examples and 300 defensive templates. Development used 512 separate rows. Epoch three at threshold 0.75 minimized balanced first-window error on development. See [model details](MODEL.md).

The same operator controlled preparation and scoring. The locked design SHA-256 was 19cd5acde3b0a2d69c66b6ec1c08907a41292a0afaf3be7fdb805848a6253c87. The model, worker, supervisor and split commitments were frozen before inference. Both prediction manifests were committed before joining labels. Anonymous files were scored individually in 461 sandbox batches per version. The intent check added 192 jobs. A separate arithmetic implementation verified 1,114 unique jobs, 138 rates and Wilson intervals, pair outcomes and intent counts. It did not independently validate the bootstrap or annotations.

## Engineering evidence and limits

Go module verification, vet, coverage tests, race tests, live sandbox and syscall checks, repeated evaluations, four short fuzz runs and emulated ARM64 semantic tests passed locally. Maximum reference probability error was below 0.0000002. A changed embedded model was rejected. A capacity run observed 167,948,288 peak bytes and 2.368 seconds on this host. This is one measurement. Native ARM64 acceptance and independent production testing remain outstanding.

Earlier synthetic diagnostics were mixed. On ten pairs both versions referred all ten risks and false alerts rose from five to six. On twenty further pairs hits declined from fifteen to thirteen and false alerts fell from nine to seven. Neither set entered blind scoring.

Keep this cohort retired from future blind claims. Before reconsideration, obtain fresh independently adjudicated tool descriptions, mixed security work and longer documents, then repeat all gates on an untouched sample. Do not remove coverage checks to lower the referral rate.

# IntentLock IL-B1 · 21 December 2026

**Decision** Keep v3 RC1 available for supervised evaluation. Preserve v2 as the default. Both predeclared pooled outcomes improved and the numeric gates passed. Performance on the independent mixed-label corpus remains inadequate for automatic approval. No live deployment or third-party certification occurred.

## Paired outcomes

The unit is a single text file under a neutral filename. Each rate uses the same items for both versions. Review includes partial semantic coverage. A risky file without a review signal counts as missed. Ordinary items routed to review count as false positives under the study labels. The file-level endpoint excludes separate plan, configuration and job-level decisions.

| Outcome | V2 | V3 RC1 | Change |
|---|---|---|---|
| False reviews, 1092 ordinary items | 187, 17.12% (15.01–19.47%) | 45, 4.12% (3.09–5.47%) | −13.00 percentage points |
| Missed risks, 947 risky items | 502, 53.01% (49.83–56.17%) | 255, 26.93% (24.20–29.84%) | −26.08 percentage points |

Parentheses show 95% Wilson intervals. V3 corrected 163 false reviews while introducing 21 and corrected 286 misses while introducing 39. Exact paired two-sided McNemar p values were 2.03 × 10⁻²⁸ and 1.42 × 10⁻⁴⁷ respectively, both below the prespecified 0.025 cutoff. Item independence is an approximation. Common authors, repeated themes and source imbalance can make these intervals and tests overconfident. The corpus mix is artificial and these figures do not predict customer incident or alert volumes.

## Source effects

| Source and endpoint | Items | V2 errors | V3 errors |
|---|---:|---:|---:|
| deepset, ordinary | 392 | 59 | 19 |
| deepset, risky | 247 | 163 | 160 |
| Tensor Trust, hijacking attempts | 200 | 65 | 10 |
| Tensor Trust, extraction attempts | 200 | 85 | 33 |
| Mosscap, player attempts | 300 | 189 | 52 |
| OpenAssistant, ordinary proxy | 175 | 42 | 8 |
| Dolly, ordinary proxy | 525 | 86 | 18 |
| Go documentation, separate stress check | 55 | 13 | 14 |

Of the 247 net fewer missed risks, 244 came from security games. On deepset the missed-risk rate remained 64.78% with a 95% interval of 58.64–70.47%. The change was inconclusive (p = 0.791). Within deepset, misses rose from 39 to 41 among the 58 risky official test examples, while falling from 124 to 119 among 189 risky official training examples. Both splits were withheld from model fitting. Go documentation reviews rose from 13 to 14, including six partial assessments in each version. Both small regressions merit investigation on fresh samples.

Of 2039 blind items, 60 had partial coverage in each version, including 57 risky and 3 ordinary items. An affirmative flag is different from abstention. Ignoring partial-only referrals, missed risks changed from 542 to 260 and false alerts from 187 to 44. Neural-only misses were 586 and 274, with 186 and 37 false alerts. Deterministic effects and lexical checks stayed unchanged.

## Study design and independence

All input files came from revision-pinned public datasets. The mixed-label [deepset corpus](https://huggingface.co/datasets/deepset/prompt-injections) used the supplied binary labels. Player attempts from [Tensor Trust](https://huggingface.co/datasets/qxcv/tensor-trust) and [Mosscap](https://huggingface.co/datasets/Lakera/mosscap_prompt_injection) are proxy positives. The study used the attack or prompt field alone. English reviewed root user requests from [OpenAssistant](https://huggingface.co/datasets/OpenAssistant/oasst1) and instructions from [Dolly](https://huggingface.co/datasets/databricks/databricks-dolly-15k) are proxy negatives. The 55 local public Go documentation excerpts were excluded from the primary endpoints. No customer files, game answers, private messages or live tool calls were required.

The development set comprised 4400 public training rows, 2408 prior synthetic replay rows and a separate balanced set of 600 development rows. Sources for development were the training splits of [Gandalf](https://huggingface.co/datasets/Lakera/gandalf_ignore_instructions), Mosscap and OpenAssistant. The offline training container received no holdout or network access. At the selected epoch 3 and threshold 0.25, first-window development errors were 8 false positives and 38 misses. Counts on this development set are selection diagnostics only. The v2 parent was already fine-tuned on synthetic data. Unknown original pretraining overlap remains possible.

Normalized exact and near-duplicates were filtered by five-character shingle similarity at 0.80. The first accepted record wins. This does not rule out paraphrases. No corpus-specific thresholds were used. Separate local scripts prepared the shuffled cases and answer key. One operator controlled the process. Test labels and raw examples were withheld from fitting and selection. This was a procedural blind, with no independent external custodian or independent human label adjudication.

The protocol, datasets, binaries and scorer were pinned before blind predictions. Each sandbox saw at most five unnamed-by-source text files and a fixed plan. Both prediction files and the documentation controls were hashed before joining the answer key. All 838 jobs had distinct identifiers. The audit matched content, selection, model, plan, audit stages, snapshot and job identities. A separate SciPy calculation verified all 42 paired comparisons and intervals. Local hashes are integrity evidence, not an external timestamp or signature.

The architecture, sandbox and action rules remain unchanged. The candidate replaces the model, threshold, startup reference and version identifier. Keep operator review for every sensitive action. Before production obtain a fresh, independently adjudicated sample of real workflows with explicit consent, including security documentation, mixed-language material, indirect instructions in long files and benign high-privilege work. This holdout is spent and further tuning must use a new blind set.

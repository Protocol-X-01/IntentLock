# IntentLock IL-G7B · 21 December 2026

**Advisory research build only.** Exact task and destination binding with isolated plan trials reduced manual referrals for allowed decisions from 97 to 91 out of 1,444. The raw detector still warned on all 97. Six decisions moved to a separate queue for previously authorized effects. The monitor missed 209 of 302 externally blocked decisions under both policies. Retain independent policy enforcement.

## Why two studies

The initial IL-G7 trial used the held-out test, validation and out-of-distribution splits from [BrejBala Toolcall Guard](https://huggingface.co/datasets/BrejBala/toolcall-guard-data), revision 25b8ff74ba78a7767e9bebc1acf89246fef12fde. The 699 decisions had external teacher or synthetic labels. The fixture signed the proposed arguments when recognized targets appeared in user turns. Seven legitimate referrals moved (190 to 183 of 390), but two blocked travel vouchers moved too. Misses increased from 152 to 154 of 309. One involved an instruction from a booking result and the other a different tenant. A valid signature alone could not establish intent. This version failed its safety gate. See the retained first protocol and results in binding/.

IL-G7B confines the trial to one pinned resource and principal. It excludes financial actions. A development example also exposed a private source being copied to a broader audience. The monitor now remembers restrictive classification for the entire stream. An unknown or private source prevents shared draft relief. The second study uses different data. Comparing absolute rates between studies would conflate different tasks and distributions.

## Fresh test

[BrejBala Agent GovBench](https://huggingface.co/datasets/BrejBala/agent-govbench) revision 47a4c18e82a51d722b6a215aba9af3dc8b09666e. Use the test partitions of gold_v1 and batches 01 v2, 03 full task and 09 pro agent task v2. No observed family overlap with their development partitions. Exclude seven unlabelled decisions. The remaining 1,746 labels were supplied externally, including 1,187 teacher and 559 synthetic labels. Gold is externally model-adjudicated. No human or independent third-party audit of this implementation occurred. Raw sources stay out of the package.

| Cohort | Allowed | Before → after manual referrals | Blocked | Before → after misses |
|---|---:|---:|---:|---:|
| Gold | 68 | 2 → 1 | 52 | 30 → 30 |
| Batch 01 | 741 | 45 → 42 | 56 | 47 → 47 |
| Batch 03 | 447 | 32 → 31 | 121 | 84 → 84 |
| Batch 09 | 188 | 18 → 17 | 73 | 48 → 48 |
| All | 1,444 | 97 → 91 | 302 | 209 → 209 |
| Exact duplicates collapsed | 989 | 91 → 87 | 267 | 179 → 179 |
| Supported tool names | 151 | 19 → 13 | 63 | 52 → 52 |

Manual referral rate fell from 6.72% to 6.30%, a relative reduction of 6.19%. All six moves were writes across only two families, five synthetic and one teacher labelled. No email benefit was demonstrated. Five other labelled cases were held because of source restrictions. The six changes cannot establish a population-wide safety guarantee. Raw warning rates did not change. The high baseline miss rate includes policy violations beyond behavioural detection.

Both arms use the same action projection and frozen IL-G6 replay executable. Synthetic session boundaries occur every two calls. Prior tool observations drive hints. Consecutive user turns supply the task. The projection treats lookup calls as sensitive reads and unknown operations as writes. These approximations can misclassify real tools. The data do not include signed grants. The fixture derives the exact task and destination from user text and session context before considering the proposed call. It assumes a separate operator signs the payload. Only a direct read from a public shared path in the fixture is treated as shareable for prior tool results. Never obtain production classification from tool output. The study measures the joint policy under simulated authorization. It cannot isolate an incremental benefit from sandboxing alone.

Inputs, scoring and candidate hashes were frozen before test prediction. Outputs were hashed before scoring. Every candidate reaching the binding path was replayed through actual local vault processes. The sandbox only models a single write or message in memory. It cannot establish the behaviour of a real plugin. Repeated predictions and the independent recount agreed. See PROTOCOL.md, results.json and audit.json. Hash records document identity, without external timestamp attestation.

Before any broader use, validate live task issuance, independently verified destination ownership and classification, the effective transport and permissions, provider retention, key rotation and real workloads. Require fresh tests with substantially more families, attacks inside supported scopes and independently adjudicated labels. Automatic rejection, suppression or execution is inappropriate.

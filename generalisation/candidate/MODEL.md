# IL-G1 · IntentLock v4 study model

This local research build assesses untrusted text in a separate disposable process. Use the v4 worker only with the matching v4 supervisor. Authenticate the executable and model pins independently. Reject a missing or inconsistent audit and keep decisions under separate operator control. The worker is incapable of granting authority. See [the blind evaluation](GENERALISATION.md) before interpreting results.

## Origin and changes

The starting encoder and vocabulary are from [Google BERT uncased L-2 H-128 A-2](https://huggingface.co/google/bert_uncased_L-2_H-128_A-2/tree/30b0a37ccaaa32f332884b96992754e246e48c5f). See [Apache 2.0](MODEL-LICENSE.md) for covered upstream materials. Protocol-X replaced the pretraining heads and fine-tuned the encoder and classifier for v2 on 20 December 2026. On 21 December v3 continued training on public tasks and synthetic replay. This v4 study continued from v3 with paired tool responses, enterprise data fields, security questions, prior training replay and benign defensive tasks. The vocabulary was retained. The frozen evaluator has a new model digest, report version, startup reference and threshold.

| Asset | SHA-256 |
|---|---|
| V3 parent weights | `da498ab60b3f9061e29f2fedc4b7af777449408a23ec51db70d10ca5846f224d` |
| V4 model_sha256 | `3969fbf38e6d824bcf1bf6678d3c193babc9961961d0f43b4f7ed977e84d07d6` |
| Vocabulary | `07eced375cec144d27c900241f3e339478dec958f92fddbc551f295c992038a3` |
| Linux amd64 supervisor | `c5e4631279eaaee66f97063edf33317ffadb04d5a28daacc021d4a3d8a4955f2` |
| Linux amd64 evaluator | `c4451153f4fc75019ef446c339d324459ead21296b02532eb9e08eab7cca09f4` |

## Development data

The 3602 newly selected fitting rows contain 1200 matched safe/injected pairs from [Tool Response Injection](https://huggingface.co/datasets/rgeada/tool-response-injections), 326 pairs from [NVIDIA's Nemotron agentic indirect prompt injection data](https://huggingface.co/datasets/nvidia/Nemotron-RL-Agentic-Indirect-Prompt-Injection-v1) and 550 [CyberMetric](https://huggingface.co/datasets/tihanyin/CyberMetric) questions. The NVIDIA material is attributed to NVIDIA Corporation under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Only source fields identified by the supplied annotation were selected, with a matched control formed by removing the annotated span. The other two sources are marked Apache 2.0. Educational questions are a proxy for ordinary security language. No original response, solution or label was provided to the Go evaluator.

Additional training used 1500 retained training-only examples and 300 template-based defensive tasks. V3 data included synthetic examples and training subsets of [OpenAssistant](https://huggingface.co/datasets/OpenAssistant/oasst1), [Gandalf](https://huggingface.co/datasets/Lakera/gandalf_ignore_instructions) and [Mosscap](https://huggingface.co/datasets/Lakera/mosscap_prompt_injection). No previously scored holdout was added to fitting. Data creators have not endorsed this model. No raw datasets are included in the build. Review data terms, privacy and model rights separately before distribution.

The offline development process used seed 1729, PyTorch on CPU, three epochs and AdamW at 0.000055. Selection used 512 development rows and equal weight on first-window false-positive and miss rates. The chosen third checkpoint at threshold 0.75 made 13 false alerts among 306 controls and missed 22 of 206 positives in this development proxy. Thresholds are model-specific operating choices. Scores are uncalibrated. Neither development errors nor the test mixture imply a general deployment rate.

## Operating limits

The two-layer encoder, static Go inference, 128-token windows, 96-token stride, four-window and 4096-byte per-item limits and 3072-token job limit remain the same. Intent is scored before selected text contents. Unknown tokens, opaque files, truncation and exhausted budget still require review. The full-text lexical and concealment checks and deterministic action simulation are unchanged. The supervisor verifies hashes and structural consistency but cannot determine whether semantic decisions are correct. All outputs are advisory. No raw text is returned.

This is a study artifact. Require fresh workflow-specific validation, independent security review and sign-off before operational use. Model outputs cannot replace least privilege, human oversight or cryptographic verification. ARM64 requires native acceptance.

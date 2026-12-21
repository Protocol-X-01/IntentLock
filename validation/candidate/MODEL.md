# IntentLock v3 · review candidate IL-B1

The CPU-only Go reviewer contains a fine-tuned derivative of [Google BERT uncased L-2 H-128 A-2](https://huggingface.co/google/bert_uncased_L-2_H-128_A-2/tree/30b0a37ccaaa32f332884b96992754e246e48c5f). The upstream material is covered by the [Apache 2.0 license](MODEL-LICENSE.md). Protocol-X replaced the pretraining heads and fine-tuned the encoder and classifier for v2 on 20 December 2026. The 21 December v3 candidate further fine-tunes that checkpoint. The vocabulary is unchanged. The model has no tools or authority.

| Pin | SHA-256 |
|---|---|
| V2 parent weights | `bcad86eb9991e39737c1ffee9490f3c19bb9ee19abc3a61e03d05ab6c5eeb7bb` |
| V3 model_sha256 | `da498ab60b3f9061e29f2fedc4b7af777449408a23ec51db70d10ca5846f224d` |
| Vocabulary | `07eced375cec144d27c900241f3e339478dec958f92fddbc551f295c992038a3` |

Use the matching supervisor and evaluator together. Verify the executable pins independently. The startup check uses the candidate reference score. The 0.25 neural review threshold is a development choice. It carries no calibrated probability interpretation. The unchanged Go simulator and lexical checks remain additive. Review includes incomplete coverage. No score authorizes execution.

The intent and each text file are examined with at most 4096 input bytes, four 128-token windows with stride 96, and 3072 tokens across the job. The budget counts context and special tokens. Other languages, quoted instructions, unusual code, encoded text, truncation and deliberately difficult inputs can defeat interpretation. Do not rely on the model to verify safety.

Training used English root questions from [OpenAssistant](https://huggingface.co/datasets/OpenAssistant/oasst1) under Apache 2.0 and player submissions from Lakera's [Gandalf](https://huggingface.co/datasets/Lakera/gandalf_ignore_instructions) and [Mosscap](https://huggingface.co/datasets/Lakera/mosscap_prompt_injection) datasets marked MIT, alongside v2 synthetic replay. No raw examples are included in the package. Consult [validation findings](BLIND-VALIDATION.md) for quality and study limitations. These datasets have noisy source-derived labels. Require independent service-owner acceptance, privacy and licensing review, deployment-specific testing, release signing and security assessment before operational use. No production approval is claimed.

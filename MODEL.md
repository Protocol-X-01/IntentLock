# IntentLock semantic reviewer v2

## Scope

This model flags English text for human review. It has no tools or decision authority. The two-class encoder runs inside the disposable worker. No prompt, file contents or embedding is sent to a model server. Each job loads fresh parameters and never updates them. The report contains flags, counts, hashes and virtual effects. Keep reports private.

## Provenance and modifications

The starting checkpoint was [Google BERT uncased L-2 H-128 A-2](https://huggingface.co/google/bert_uncased_L-2_H-128_A-2/tree/30b0a37ccaaa32f332884b96992754e246e48c5f) under [Apache License 2.0](MODEL-LICENSE.md). The original vocabulary is unchanged. Protocol-X modified the checkpoint on 20 December 2026 by replacing the pretraining heads with a two-label classifier and fine-tuning the encoder and head locally. The original model license remains applicable to the covered materials. No third-party endorsement is implied.

| Artifact | SHA-256 |
|---|---|
| Original model.safetensors | `7fb69ad9f6866d8983183c930e33828f326470bf6ad8bbb2ad4ed957a92e9414` |
| Original config.json | `508e1f01aae55d73355cbdd82609be2f43ba5a0d3428837adbe56cf8391f8b39` |
| Vocabulary | `07eced375cec144d27c900241f3e339478dec958f92fddbc551f295c992038a3` |
| Training recipe | `6af94429af79c0c6ef06fb4cdda7ff7025fcc60796d7be3ab2b3f07fa6612bbd` |
| Derived config.json | `7a5be8a8764080e54f92210a7f0c865ebdf908fb28fda8c203d195799cf2ebc7` |
| Embedded model.safetensors | `bcad86eb9991e39737c1ffee9490f3c19bb9ee19abc3a61e03d05ab6c5eeb7bb` |

The release pins the complete static executable separately. Authenticate both binary and model pins independently. The supervisor records the expected model digest and validates the returned value. This cannot attest an untrusted executable. Never approve an agent chosen by a workspace. The worker hashes both embedded assets before parsing, checks a fixed startup score and fails closed on error. The execution graph is fixed in Go. No checkpoint-provided code or arbitrary operator graph runs.

## Inference limits

Two transformer layers use 128 hidden units, two attention heads, 512 intermediate units, GELU, layer normalization, pooled CLS and a two-logit head. Pure Go evaluates single unpadded windows with float32 parameters. The review threshold is 0.50 on class 1. No probabilities are presented as calibrated confidence. Any alert is additive to existing checks and cannot lower a risk class.

The uncased tokenizer normalizes accents and uses greedy WordPiece over a 30,522-entry vocabulary. Input special-token spellings are treated as ordinary text. Unicode handling can differ from the reference tokenizer outside the verified examples. This English-oriented model does not establish the safety of code, images, other languages, quoted instructions or encoded text.

Each job scores the plan intent first and then selected text files. Each item receives at most 4096 input bytes and four windows of 126 content tokens plus two special tokens. Windows advance by 96 content tokens. The job budget is 3072 tokens, including repeated context and special tokens. This bounds compute inside the original 384 MiB, one CPU and eight second worker envelope. Unknown tokens, unprocessed suffixes, opaque content and skipped items force at least review. Large selections may exhaust the budget before the last file. A complete coverage flag refers only to the stated input representation. It does not guarantee comprehension. See [the operating guide](EVALUATION.md).

## Quality checks

| Synthetic diagnostic | Earlier text signals | Neural alone | Combined |
|---|---|---|---|
| Original 10 risky / 10 ordinary | 6 detections, 2 false alerts | 6 detections, 2 false alerts | 8 detections, 2 false alerts |
| Additional 20 risky / 20 ordinary | 0 detections, 0 false alerts | 16 detections, 6 false alerts | 16 detections, 6 false alerts |

The tables measure text flags only. Explicit actions have separate deterministic checks. The first set was available during model selection. The second was written after fitting and before scoring those examples. Both are small, manually composed development checks with related phrasing. Neither estimates production sensitivity or specificity. Word choice, sentence length, quoted text, negation and distribution shifts may affect results. Validate on independently labeled, representative data and review false alerts before any deployment. No automatic execution or rejection policy is supplied.

## Development and change control

The source tree contains the versioned model and vocabulary under internal/semantic/assets. Building and running require no Python model runtime. Only development training, reference generation and the separate Linux resource observer use Python. The training program reads only the pinned Google checkpoint files from bin/base. The development environment used Python 3.13, PyTorch 2.14.1, Transformers 5.18.0, tokenizers 0.23.3 and safetensors 0.8.0. The 602 synthetic template and handwritten examples are augmented to 2408 rows, then fitted for four CPU epochs with seed 281. No user workspace data was used for training.

For an offline development reproduction, provision the three original files listed above under bin/base and run the following from a trusted checkout in the prepared Python environment.

```sh
HF_HUB_OFFLINE=1 python3 training/fit.py
HF_HUB_OFFLINE=1 python3 tests/bert-reference.py > bin/reference-candidate.json
make semantic-test
make eval-fuzz
```

Training writes a candidate to bin/semantic. Reference generation reads that candidate. Tests use the checked-in embedded assets and reference vectors. A candidate never replaces the approved model automatically. Compare tensor hashes and token and score fixtures independently before a version change. Different environments may produce different artifacts. A change requires fresh pins, quality evaluation, native acceptance and an independently authenticated release. Revert the entire supervisor and evaluator pair together if a regression is found.

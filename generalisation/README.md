# Reproducing IL-G1

Use [the study report](GENERALISATION.md), [the design](PROTOCOL.md) and [the revision list](sources.tsv). The v4 study worker is a separate local artifact. The default Go build and the v3 trial remain available. The study has no privileges to execute proposed actions or accept approvals.

## Recheck retained evidence

From the IntentLock checkout, use a Python 3.13 environment with PyArrow 26.0.1 for data handling and system Python with NumPy and SciPy for statistics. The training environment uses PyTorch 2.14.1, Transformers 5.18.0, tokenizers 0.23.3 and safetensors 0.8.0. For the local Linux amd64 host the study used Go 1.27.4. Set VENV to the approved local development environment.

```sh
sha256sum -c generalisation/freeze.sha256
sha256sum -c generalisation/sources.sha256
sha256sum -c generalisation/splits.sha256
sha256sum -c generalisation/predictions.sha256
sha256sum -c generalisation/intent-predictions.sha256
"$VENV/bin/python" generalisation/test_study.py
make generalisation-audit
```

Use make generalisation-package for an isolated rebuild. This expects the v2 checkout, local dependencies, patch, Syft, GNU tar and the existing unprivileged user session required by the sandbox. The target checks the actual amd64 executable hashes against the frozen record. Archive metadata and SBOM timestamps may change. No deployment is performed.

## Fresh replay procedure

Never overwrite an earlier run. Use a clean copy of this checkout including the retained IL-B1 inputs, old training data and blind-study hash records. Use an empty bin/g1 directory and save the supplied run-specific manifests separately. Keep the original source checksums. Replays after results are known do not constitute a new blind evaluation.

1. From the root run sh generalisation/fetch.sh. Only this step downloads pinned public dataset files. Inspect data terms before use. Treat every row as hostile inert data and keep the raw directory private. The input datasets contain material unsuitable for display, execution or inclusion in prompts. No code from the data repositories is executed. Restore the authenticated v3 RC1 amd64 package under bin/g1/intentlock-eval-v3-rc1-linux-amd64. Check its internal manifest and compare to the prior release record.
2. Run generalisation/prepare.py with the development interpreter. It checks prior evidence before deduplication and separates the key. Copy bin/g1/splits.sha256 to generalisation/splits.sha256 in the new copy. Run generalisation/intents.py prepare with the same interpreter. The optional duplicate check uses a fresh bin/g1/recheck directory with a raw symlink to ../raw, then generalisation/recheck.py. Compare the five JSONL files byte for byte. The alternate index order and floating-point Jaccard check are a consistency check, not independent annotation.
3. Run sh generalisation/train.sh with VENV set and stdout redirected to bin/g1/train.log. Bubblewrap blocks network access and mounts only the approved training and development files, v3 assets, training code, system libraries and temporary resources. The CPU fit writes under bin/g1/models. Only the development phase uses PyTorch. Holdout material is outside the training container. Run generalisation/build.py using the same development interpreter. This creates an isolated candidate source copy, regenerates reference outputs and compiles the static binaries. Different toolchains may not reproduce the pinned artifact.
4. Run bash generalisation/freeze.sh in the new copy. Do not alter the frozen recipe or binaries thereafter. Run bash generalisation/run.sh predictions and wait for both manifests. Prediction scripts access anonymous file batches or neutral read-only plans. They never load the held-out label key. File-level and intent-level joins reject malformed evidence. Job IDs are random.
5. After both commitments run bash generalisation/run.sh score. This opens the labels, computes the prespecified comparisons and runs an independent SciPy arithmetic check. The independent script checks counts and Wilson intervals, not bootstrap resampling or the truth of labels. Use STRACE pointing to a trusted strace executable and run bash generalisation/qualify.sh for the Go regression suite. QEMU is required for the ARM64 unit check.

Raw data, text-bearing split files and per-item results are local under bin/g1 and excluded from distribution. Do not publish them. Protect these files and respect institutional retention controls. The model artifact, aggregate reports and local hashes are separate. The hashes do not provide external attestation. Replacing an earlier study or changing a gate after observing the results invalidates a blind comparison.

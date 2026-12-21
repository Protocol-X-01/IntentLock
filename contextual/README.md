# IL-G3 · local study and replay

Read [the decision](STUDY.md), [locked protocol](PROTOCOL.md), [model note](MODEL.md) and [aggregate results](results.json). Only the v6-advisory overlay is packaged. Root builds still use v2. No service was installed or tool invoked by the temporary agent.

## Using the advisory trial

Use a verified, read-only snapshot containing the selected description. Follow the archive's EVALUATION.md for sandbox prerequisites and executable, snapshot and plan pins. The approved plan file must contain exactly the two lines below, with the matching path and a final newline. The example assumes a file named 0. Plan files are regular files outside the workspace. Only the operator selects and authenticates the plan.

```text
intent inspect tool description
read 0
```

The primary model evaluates the request, file name and contents under the existing signal and budget rules. The secondary classifier runs on the file only for narrowly eligible alerts. The Go reviewer is temporary and local. It rehearses the explicit read under sandbox isolation. It never runs an MCP server, invokes the described tool or generates a new plan. Treat both possible second opinions as mandatory review. Consider a description_consistent result alongside source provenance and human review. The signal cannot verify behavior. Reject other versions, malformed evidence and missing pins.

## Recheck local evidence

Run from the repository root with GOWORK=off and GOTOOLCHAIN=local. Keep the owner-only bin/g3 directory, earlier B1/G1/G2 study evidence and pinned Go toolchain. Use a separate Python with NumPy and SciPy for reporting. Each manifest is checked separately because the inherited and new writers use different whitespace separators.

```sh
set -e
for f in contextual/*.sha256; do sha256sum --status -c "$f"; done
make contextual-audit
python3 contextual/live_advisory.py
```

The second audit uses independent set calculations and SciPy Wilson bounds. It does not independently recalculate the server bootstrap or resolve disputed annotations. make contextual-package rebuilds in isolated staging, verifies all three native executable pins, tests the host archive, creates CycloneDX inventories and cross-builds ARM64. Archive timestamps may differ. Save prior archives separately before a rebuild.

## Reproduction sequence

Use an isolated copy with a fresh bin/g3 and the same retained predecessor evidence. Preserve the published manifests for comparison. Move run-specific v5, v6, build, advisory, replay, votes and delivery manifests out of the replay copy before creating new commitments. Random job IDs differ. This is a replay after unblinding. Do not claim a second blind study.

1. Set umask 077. Run sh contextual/fetch.sh. Only this stage downloads assets. Require HTTPS and sources.sha256. The [MCPTox repository](https://github.com/zhiqiangwang4/MCPTox-Benchmark) and [independent model](https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2) are revision pinned. No tool implementation or model-supplied code runs. Keep the corpus, classifier and individual outputs private.
2. Use the G1 development Python (PyArrow, torch, transformers, sentencepiece, safetensors) for contextual/split.py. Verify data.sha256. Set VENV to that environment. Run sh contextual/judge.sh with stdout redirected to bin/g3/votes.jsonl, then hash the file into contextual/votes.sha256. Independently run sh contextual/train.sh with stdout redirected to bin/g3/train.log. Both use Bubblewrap with separate read-only inputs, no network and no GPU.
3. Run python3 contextual/run.py v5. The frozen script evaluates each snapshot with a single explicit read. Retain the shipped selected assets for exact binary replay. To regenerate instead, first set aside contextual/assets and selection.json in the replay tree and run contextual/select_model.py with the development interpreter. Compare byte hashes before proceeding. Run python3 contextual/build.py and sh contextual/freeze.sh. No changed artifacts constitute the original frozen checkpoint.
4. Run python3 contextual/run.py v6. Require both prediction manifests before running contextual/results.py and contextual/audit.py. Use a trusted STRACE path and bash contextual/qualify.sh for the failed study's engineering checks. Python contextual/live.py covers synthetic controls and selected development descriptions only.
5. Run sh contextual/advisory.sh in a clean copy with no existing advisory staging tree. Restore the archived advisory.sha256 to verify the build. Use bash contextual/qualify-advisory.sh, python3 contextual/live_advisory.py and python3 contextual/replay.py run. The final command verifies all decisions against v5 and trial observations against the study. The active advisory rule is in [the policy patch](advisory.patch).

The [study builder](build.py) layers over the existing v4 and v5 overlays. Its testdata directory contains source fragments copied into candidate packages. Go ignores those fragments in the default checkout. The trial context digest is recorded inside the report and in the supervisor events. Local checksums provide consistency checks only. Require independent authentication before relying on any executable.

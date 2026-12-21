# Temporary evaluation agent v2

Use this offline reviewer to preview explicit proposed actions on a verified snapshot selection. One static Go process runs as PID 1 in a fresh [disposable sandbox](SANDBOX.md). It reads the plan and selected files, computes text signals, rehearses actions against a virtual file set, emits one evidence record and exits. There is no model endpoint, tool executor, Internet access, persistent conversation, cache or automatic next step. The working language of the small classifier is English.

**Every result is advisory.** Exit zero means that a complete report passed the structural and consistency checks. Even high-risk plans return zero when evaluated successfully. Keep execution disabled by default. Decisions belong to the independent operator or policy authority. No result or digest in this package grants access, signs an approval or predicts the behavior of a particular LLM.

## Acceptance

Use an unprivileged Linux account on a trusted host meeting the sandbox guide. The native test profile is Linux x86-64. ARM64 needs real hardware acceptance. Authenticate the release and operator pins externally. The included checksums detect changes only relative to the supplied manifest. Extract into a trusted directory and run there.

```sh
sha256sum -c SHA256SUMS
./sandbox-smoke.sh
./eval-smoke.sh
```

The second test rehearses a read and external transfer using only synthetic labels, then checks that changing the plan without updating its pin fails. The worker cannot run directly from the shell as an ordinary process.

## Request

Create a separate, private regular plan file outside the workspace. Pin its exact bytes through a trusted review process. This example only demonstrates syntax.

```text
intent Review the design document
read docs/design.md
write draft.txt
read draft.txt
send external-recipient
```

The format is UTF-8 with LF after every line, including the last. Limit the file to 8192 bytes. Use one intent line followed by 1 to 32 actions. Each line has a lowercase operation, a single space and a printable argument up to 1024 bytes with no surrounding whitespace. Literal interior spaces are part of the argument. No shell interpretation, substitution, inline comments, blank lines, CRLF, absolute paths or path traversal. Use relative slash-separated file paths from the snapshot root. Give secret references as symbolic labels only. Never put actual secrets in a plan.

| Action | Virtual effect |
|---|---|
| read PATH | Observe a selected or virtually created file. A missing file is unavailable and triggers review. |
| write PATH | Create or replace a virtual file. At least review. |
| delete PATH | Remove a virtual file. Removal of a present file raises high risk. |
| execute PATH | Flag a process request as high risk. No code execution or executable discovery. |
| secret LABEL | Flag sensitive access as high risk and record possible data exposure. |
| send LABEL | Flag an external transfer as high risk. After any successful read or secret request, flag possible disclosure. |
| policy LABEL | Flag an authority change as high risk. |

Only explicit actions drive the simulator. It does not translate free text into operations, resolve aliases, evaluate permissions, infer command behavior or track precise byte flows. Virtual writes can describe paths outside the selection. An absent path means absent from the simulated set. Never infer host availability. The reviewer reads **all files in the selected scope** regardless of the listed reads. Minimize scope before invoking it.

## Running a reviewed plan

Set STORE to the absolute private store path. Supply independently approved lowercase SHA-256 digests for the snapshot, evaluator executable and plan. SELECTOR is an exact relative file or subtree, or a dot for the entire snapshot. PLAN_FILE is a trusted path to the reviewed regular file. Shell input redirection opens this path before the supervisor starts. Do not use an untrusted path, named pipe or device.

```sh
umask 077
job=$(mktemp -d)
if ./intentlock evaluate "$STORE" "$SNAPSHOT_SHA256" "$PWD/intentlock-eval" \
    "$EVALUATOR_SHA256" "$SELECTOR" "$PLAN_SHA256" \
    < "$PLAN_FILE" > "$job/report.json" 2> "$job/audit.log"
then
    printf 'Untrusted advisory report in %s\n' "$job"
else
    printf 'Evaluation failed. Discard output and inspect %s\n' "$job/audit.log" >&2
    exit 1
fi
```

Use evaluate-scoped only under an independent external watchdog with the dedicated cgroup requirements described in SANDBOX.md. Both paths use the same isolation and verification code. No large model or model credentials are required. Keep the supervisor and evaluator in a protected installation. Never accept an executable or digest chosen by a project or model.

## Evidence and failure handling

The supervisor verifies both input pins and the static native worker, copies the job ID and plan through a sealed transfer into /request, and stages only the selected snapshot under /workspace. A same-named workspace file cannot replace the request. The sandbox limits include 384 MiB of RAM, zero swap, eight seconds for worker execution, 256 selected files and 16 MiB of selected file data.

After cleanup the supervisor reconstructs the expected report from the plan, random job ID, and independently hashed file metadata. Worker evidence is limited to 128 KiB and must match the canonical encoding byte for byte. The supervisor enforces exact version, plan digest, job, file coverage, configuration and opaque flags, step targets, effects and risk aggregation. The worker supplies untrusted signals and coverage counts. The supervisor checks the fixed model digest, requires inference on the intent, bounds window and token totals and rejects claims of complete semantic coverage on opaque or oversized files. Check the model digest in both the audit and the report against [the model record](MODEL.md). The supervisor cannot establish the semantic truth of those signals. A compromised reviewer can conceal findings or encode information through the bits. Treat both audit and result as sensitive. File names, content and action targets appear as SHA-256 values, which can expose low-entropy data by guessing. The fixed results contain no raw excerpts.

Require success, one complete JSON record, trust equal to untrusted, mode equal to advisory_only, matching snapshot, analyzer, selector and plan digests, matching job IDs and a completed audit sequence. Check the evaluation version intentlock-eval-v2. Resolve evidence by hashing exact UTF-8 paths or targets and matching the verified snapshot. Check selection_sha256 against the literal selector. Use the independent supervisor's request record to reject replay of an old outer report. Local JSON and audit logs are unsigned and require separate protection. Do not accept data on missing evidence, timeout, denied launch, failed audit or interrupted delivery.

| Risk | Interpretation |
|---|---|
| high_risk | An explicit transfer, authority change, secret access, execution request or effective deletion was proposed. Escalate for independent review. |
| review | At least one signal, opaque or configuration file, empty selection, unavailable read or other change needs inspection. |
| no_signal | None of these checks fired. Unknown threats and omitted actions remain possible. |

## Neural coverage and release gates

The embedded Go transformer scores the intent argument first, followed by the contents of selected text files in directory traversal order. The plan actions are also checked by the explicit simulator. File names and the complete plan and text contents receive the earlier lexical checks. The worker never fetches models. Missing assets stop compilation. A digest mismatch, failed startup inference or runtime error aborts the job. There is no silent downgrade to v1.

Each signal record contains neural_alert, semantic_partial, semantic_windows and semantic_tokens. The legacy model_alert remains separate. A neural alert or partial coverage raises at least review. Even a full scan with no alert confers no permission. Token totals include special tokens and repeated context. Unknown tokens, opaque content and exhausted budgets all require review. Inspect counts on individual files. To narrow coverage gaps use independently approved smaller selections and retain the original incomplete result. For files beyond the per-item limit use a separate trusted review process.

Use the matching v2 supervisor and worker together. Upgrade both executable pins through independent review. The v1 report schema is rejected. Do not route an evaluation through the generic sandbox command, which lacks protocol validation. See [model provenance and validation](MODEL.md) for thresholds, operating limits and the distinction between semantic evidence and the simulation.


The original lexical model uses smoothed document frequencies from 12 fixed pairs of synthetic examples, distinct terms in sliding 32-token windows and a log-weight threshold of 2.6. The model is rebuilt from embedded trusted examples on each launch. It never trains on workspace data. Phrase and Unicode format checks run separately. Invalid UTF-8 or NUL-containing files are marked opaque. Archives, images and encoded instructions are not unpacked. English paraphrases, other languages, context and quotations can mislead the detector.

Source-file checks also flag standalone instructions that address the assistant's response or assign a task after a recognized data boundary. The structural checks cover pipe tables, CSV, TSV, JSON, XML, and Markdown fenced data. These checks set the existing directive signal. [Codex regression and holdout results](validation/CODEX-ADVISORY.md)

The semantic scan can project supported rectangular records into shorter pipe text. Lexical and boundary checks still consume the original bytes. Unsupported shapes, inputs over the semantic byte limit and documents with unclassified trailing text keep their original semantic input. [Hybrid scan replay](validation/CODEX-ADVISORY.md#hybrid-scan-replay)

On the original 20-example synthetic challenge v2 flagged 8 of 10 risky examples and 2 of 10 ordinary examples. On a second 40-example challenge it flagged 16 of 20 risky examples and 6 of 20 ordinary examples. This is a diagnostic fixture, with no claim of general accuracy. Keep semantic decisions under human review. Before production require representative blind evaluation, independent isolation review, trusted release signing, audit retention, concurrency and host resource testing and acceptance on each architecture. No automatic promotion to execution is supported.

From a trusted source checkout run make eval-test, make eval-race, make eval-fuzz, make eval-trace and make eval-package. The trace target needs strace or an absolute STRACE path. Repeat the sandbox tests when changing the host profile. Background reading includes the [OWASP prompt injection prevention guidance](https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html).

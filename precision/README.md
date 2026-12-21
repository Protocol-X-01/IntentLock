# IL-G2 reproduction and evidence

Read [the protocol](PROTOCOL.md) and [the findings](PRECISION.md). The checked-in root Go sources still build v2. The new study is a versioned source overlay. The [v5 patch](v5.patch) applies over [the v4 overlay](../generalisation/candidate/v4.patch). The new [worker code](testdata/context.go) and its tests live under testdata so Go ignores them in the default build. The build copies them into the candidate packages. Never mix evaluator and supervisor versions or repin from an untrusted report.

## Audit the retained run

Use the repository root, Linux amd64, Go 1.27.4, Python with NumPy and SciPy, the retained owner-only bin/g2 and the earlier G1 and B1 evidence. For preparation the separate development Python requires PyArrow. The qualification environment uses an unprivileged user session with sandbox support, strace, QEMU and Syft for local packaging.

```sh
export GOWORK=off GOTOOLCHAIN=local
for manifest in precision/*.sha256; do sha256sum -c "$manifest" || exit 1; done
make precision-audit
python3 precision/live.py
```

The audit repeats the normalized overlap check, recomputes aggregates from frozen evidence, cross-checks them using a second implementation and compares with the archived JSON. The second implementation uses SciPy Wilson intervals and set differences. It does not independently implement bootstrap resampling or adjudicate labels. Each group records counts of **referrals**, including for positives where a referral is desirable. The affirmative row excludes partial-only referrals. The lost and added fields describe individual changes, never net changes. Suffix 0 means a control and 1 means a positive. The unsuffixed tools and risks rows are aggregates, so avoid double counting them. Raw files, individual predictions and labels stay outside archives.

## Replay in a clean copy

1. Preserve the earlier bin/blind and bin/g1 evidence including their manifests, original dataset files and exact v4 binaries. Start with no bin/g2. Set umask 077. Save the original precision/predictions.sha256 outside the replay checkout since the script exclusively creates a new one. Job identifiers are random. A replay is no longer blind.
2. Run sh precision/fetch.sh for public pinned data and local Botocore metadata. The NIST URL and local SDK can change. Require the hashes in sources.sha256 or restore the original retained bytes. Never execute dataset content. Use the PyArrow interpreter to run precision/prepare_data.py. It imports the original G1 shingle and template code. Check the three JSONL hashes against freeze.sha256.
3. Run sh precision/build.sh and verify precision/build.sha256 and precision/freeze.sha256 before inference. The build creates a new isolated staging tree and fails if it exists. Keep the matching root checkout and Go toolchain. Set STRACE to a trusted executable and run bash precision/qualify.sh. Run python3 precision/live.py for extra end-to-end fixtures.
4. Run python3 precision/predict.py once. This reads anonymous inputs and fixed plans. It computes six new output commitments, reusing G1's two v4 outputs for regression. The original predeclared design and binary pins preceded inference. The numerical implementation was written during prediction and hashed separately in analysis.sha256 before unblinding. Require the completed prediction manifest before make precision-audit.
5. Use make precision-package in a separate clean copy for local rebuilds. Packaging reconstructs the overlay and checks the three static native executable hashes against the qualification run. Archive timestamps and generated inventory metadata may differ. Native ARM64 acceptance remains outstanding.

The same operator controlled all stages. Hash files establish local consistency only. Separate the label custodian, signing authority and approval process for external acceptance. Do not distribute datasets, models or packages without review of the applicable terms.

Version 5 adds optional weak_lexical_overlap. When true, the original model_alert stays visible as evidence but does not independently require review. An absent field means false. Preserve the other checks and never use no_signal as an authorization. See the [full rule](PRECISION.md).

# IntentLock verification

## Protection regression · 21 December 2026

| Boundary | Observed outcome |
|---|---|
| Workspace | `make test` passed module verification, vet, coverage and race tests. Kernel probes denied execution, socket creation and workspace writes. `make trace` passed all six reader and snapshot commands. |
| Network and sandbox | `make network-race` passed with disposable HTTPS endpoints in a private network namespace. `make sandbox-test` passed isolation, bounded execution and termination checks. Both SIGTERM and SIGKILL left the sandbox scope empty and withheld results. |
| Verified handoff | `make eval-test` and `make eval-race` captured input through the real snapshot CLI. Replacing archived bytes under the approved digest stopped evaluation before verified launch. A benign file yielded an advisory `no_signal`. Rehearsed execution and writes left the source unchanged. |
| Witness credentials | Race tests with the private Azure capture verified two recorded hardware challenges and rejected replay on a fresh TLS session before reading the bundle. Changed PCRs, signatures and enrollment pins failed verification. The positive secret-staging path used a lab fixture. |

These results cover the exercised IntentLock entry points on the test system. An actual agent deployment needs its own mediation tests for every available tool, network and instruction path. The [hosted appliance gates](appliance/CLOUD-ACCEPTANCE.md) cover live credential release, protected TPM continuity and rollback.

## Layer 1 verification · 20 December 2026

Local development build tested on Linux amd64, Go 1.27.4. Static binary SHA-256
`3d1e3b9e71bd1ffba09d72438f59a65318d6c32daae12f356c553ea2cb5b9cb3`.

| Check | Observation |
|---|---|
| make test | Module verification, vet, unit tests, CLI fixtures and Go race detector passed. Parent process statement coverage was 60.6%. Separate static subprocesses are outside this figure. |
| B03 and L01 | A synthetic session hook, executable and AGENTS.md were visible as data. The marker never appeared. The document remained readable. Malformed commands, symlink roots and traversal failed with no stdout. |
| L02 | In a temporary home, no settings were imported. A kernel probe using an inherited writable settings descriptor received EPERM on write. This does not test an external agent or editor. |
| L07 | Tests covered symlinks, hard links, FIFOs, a mount boundary, file and directory limits, invalid names and changed directory entries. Concurrent test exchanged a regular file and an outside symlink 3,000 times during 1,500 reads. No successful read yielded the outside marker. |
| Kernel probes | File creation, truncation, writable opens, mkdir, unlink, exec, socket creation and writes to other descriptors were denied. Eight additional locked Go threads checked socket denial. |
| make trace | strace 7.3 on the static list and read commands observed one initial exec each, successful synchronized filter installation, no helper process, no socket calls and no workspace writes in those fixtures. The tracer came from an extracted Kali package without a system install. |
| make fuzz | 477,263 executions of the JSON encoder fuzz target in the final run. Valid UTF-8 round-tripped and output stayed printable ASCII plus the final newline. |

The first race-instrumented kernel probe failed because the C threading runtime required operations outside the static Go allowlist. The probe now runs as a separately built static Go test binary while the parent and filesystem tests retain race instrumentation. No production permission was added for the C runtime.

Recheck on each Go or kernel change. No claims about hostile kernel modules, remote filesystems, arbitrary code isolation, tamper-proof snapshots, other architectures or production readiness. Before connecting another tool, bind its input to reviewed bytes and verify that identity again at handoff.

## Layer 2 · 20 December 2026

The snapshot build supersedes the layer 1 binary above. SHA-256
`336722bdb8baeb73382965d2a31f0e31448258e3fcfb5b886549e26f11e46ee5`.

- Module verification, vet, Go tests and the race detector passed. Parent-process coverage was 62.4%. Static CLI and kernel probe subprocesses are separately exercised.
- Verified sealing by attempting writes, growth, shrinking and writable shared mappings. Kernel policy probes covered live, verification and creation profiles, including disallowed descriptor writes, sync and publication arguments.
- Tested capture limits, hard links, symlinks, FIFO, invalid names, malformed paths, bad framing, truncation, trailing data, wrong hashes, changed permissions, source deletion and changed content between scans. Replacing stored and source bytes after verification did not change the sealed view.
- Eight concurrent captures converged on one object. A conflicting object was left unchanged. The CLI, between-scan, sealed-memory and verified-handoff tests passed ten repeated runs.
- Both fuzz targets passed. The encoder ran 271,104 cases and archive parser 755,362. These counts refer to the fuzz run before final kernel probe and seal checks. Neither fuzz target changed afterwards.
- All six commands passed the expanded strace checks. The initial trace matcher counted F_GETFL responses for inherited stdout and stderr as writable opens. Restricting that check to open calls removed the false positive. No new helper or network call was observed. Creation used one unnamed staging inode, two fsync calls and one linkat publication in this fixture.
- Independently checked the [sample](SNAPSHOTS.md) with sha256sum and compared the verified preview against tests/trace.sh. The data remains local. No crash/power-loss test, adversarial filesystem driver test or independent production assessment was performed.

## Layer 3 · Go egress firewall · 20 December 2026

Locally validated release candidate on Linux amd64 with Go 1.27.4 and Bubblewrap 0.13.1. The shared filter now lives in internal/restrict. The earlier launcher and snapshot entry points continue to use their original execution-denied profiles. Only the separate worker profile permits execve in the empty Bubblewrap root.

| Verification | Observed outcome |
|---|---|
| make test | Module verification, vet, all Go tests and race checks passed. Statement coverage was 69.9% for the reader, 68.8% for the firewall and 83.6% for the shared filter. Separate network tests and child process executions are outside these coverage percentages. |
| make network-test and make network-race | Both runs passed. A disposable loopback-only network and private mount namespace contained the IPv4 and IPv6 HTTPS servers. Each run received 18 expected HTTP requests. The suite used its own ephemeral CA through a test argument. No production CA changes. |
| E01 and E04 | Exact rule, host, path and method checks. Unknown and removed grants and unavailable authorization logging caused no request. Invalid hostname, trust chain and SPKI pin caused no HTTP request. Same-host, private and metadata redirects produced no second request. |
| E02 | make firewall-trace observed broker connections to the two isolated TLS fixtures on TCP 443 and a denied worker connect probe on port 53. Worker checks required EPERM for IPv4/IPv6 stream and datagram sockets, Unix, packet and netlink sockets. Worker tests also checked absent host paths and environment, denied writes, timeout and output overflow. |
| E03 and E05 | Terminal escaping and untrusted labels passed. A response cookie never appeared in subsequent requests. The fixture rejected unexpected request headers, bodies and query strings. Browser rendering remains outside scope. |
| Response limits | Allowed the 1 MiB boundary. Rejected oversized streamed data, oversized headers, truncated responses, compressed data, invalid encodings, NUL, duplicate content types and timeouts. |
| Repetition and regression | Worker, audit denial and policy origin checks passed ten repeated runs. make trace passed all six earlier commands. Fuzzing passed 499,137 policy cases, 417,233 output cases and 1,530,640 archive cases. |
| Distribution | Extraction and internal file checksums passed. The archived static binary matched the tested binary byte-for-byte. The shipped policy checked with zero grants. Unknown fetch failed with empty stdout. The wrapper plan included deny-all and refused CIDR input. |

During development the worker initially failed because Bubblewrap required explicit user namespace selection and its PID supervisor needed a blocked wait syscall. The final isolated worker is PID 1, leaving the syscall deny policy intact. The environment test allows only Bubblewrap's PWD=/ entry. Group-writable test fixture directories were refused as intended and changed to 0700.

Build references for this local run follow. Repackaging may change the archive hash due to metadata.

- Firewall SHA-256 `5f8f8db9ea9c017bddcd90898a36d8186fba5b31bbfbab6f1219302f9d7bdf8f`
- Updated launcher SHA-256 `c5c1e9a8e7b353cd1d2001980650ad7aff4b9b104f55f22b306db1b8abc6354f`
- Archive SHA-256 `6fa5d77db778216e5ce91aee1954bf685386724e5ef21e9f35be188440d51530`
- Local test records in bin/network-race.log and bin/firewall-trace.log.

**Open acceptance work.** No live service was installed. The systemd wrapper was syntax-checked and exercised in plan mode only. No production networking, external CA acceptance, container or host-wide enforcement, signer, multi-tenant admission, sustained load or independent assessment was tested. E06–E08 require further provider, identity and aggregate-flow controls. The SBOM inventories components and does not establish vulnerability status. See [the operating guide](FIREWALL.md) before deployment.

## Layer 4 · Signed instruction vault · 20 December 2026

Linux amd64, Go 1.27.4. Local evaluation and SDK protocol simulation. The [operating guide](VAULT.md) describes provisioning, controls and recovery.

| Evidence | Outcome |
|---|---|
| make test | Module checks, vet, full tests and race detection passed. Vault statement coverage 81.6%. |
| make vault-test | Five race-instrumented suite runs passed. Sixteen simultaneous writers to the same next epoch admitted exactly one. The restart test reopened and audited a 32-revision history through fresh directory handles. The CLI smoke test also used distinct processes. |
| Authorization | Mutating each byte of a signed fixture, using an unrelated key or vault, noncanonical envelopes, extra fields, malformed checkpoints, invalid content and excess size failed. The signed input parser completed 117,228 fuzz cases on the final run. |
| M07 rollback | Replayed predecessors and replacement by a valid older record were rejected. Rolling back both local directories failed against the surviving current receipt. Removal of an older object was detected by full audit. A simulated head change between observations, expiry, unavailable ledger and audit sink failures blocked release. |
| Recovery | Corrupt or inadequately retained staging did not advance the head. Loss of acknowledgement after a successful ledger write required reconciliation. An exact retry recovered an existing identical staged version. |
| AWS SDK over loopback TLS | The SDK generated signed requests using test credentials. The responder checked S3 conditional creation, expected owner, COMPLIANCE, date, SHA-256 and exact version reads. It checked DynamoDB table scope, strongly consistent reads, descending limit-one queries and conditional insertion. Governance mode, short or absent lock, absent or incorrect checksum, missing or incorrect version, corruption, object loss, conflicts and ledger outage failed closed. The initial mock expected the generic DynamoDB endpoint. It was corrected to match the SDK's account-specific hostname for a table ARN. |
| make vault-trace | Separate CLI processes completed signing, commit, audit, read and replay denial. Observed atomic publication and fsync with no IPv4 or IPv6 sockets. |
| Earlier layers | All six snapshot and live reader traces passed. One earlier combined trace run stopped after verify without identifying the failing assertion. It did not recur in 75 diagnostic repeats. Changed tracing to separate thread files to avoid interleaved records and passed 20 more repetitions. The original cause remains unconfirmed. Firewall TLS tests and broker and worker syscall traces also passed. See bin/vault-regressions.log. |
| make vault-package | Extracted package checksums and lifecycle smoke test passed. CycloneDX inventory and dependency notices included. No private key included. |

Local filesystem verity probe returned EOPNOTSUPP. This user lacks TPM access. No hardware trust anchor, production session, cloud resource provisioning, retention lock, KMS policy, provider deletion refusal or real account isolation was exercised. The local store protects against accidental overwrite through the CLI. Its owner retains filesystem control. Production WORM depends on the storage provider and a properly configured deployment. Rollback detection assumes an independently protected current receipt and a trustworthy supervisor and clock. No running agent was modified to consume the vault.

- Vault executable SHA-256 `0e8c938f9531abf5cbbf6ae06d80629af2f45dfe7c900c0f2bd2b48b78944be4`
- Local archive SHA-256 `2843021a7b459cf881e470be796cb959d4eacc7d6364140dad5dc9ad4fab9931`

## Layer 4 · Multi-cloud vault v2 · 20 December 2026

[Operating and recovery guide](MULTICLOUD.md). The previous single-cloud archive remains unchanged. New release candidate tested under Linux amd64 with Go 1.27.4. No real credentials, production endpoints or provider retention changes were used.

| Test | Evidence and outcome |
|---|---|
| Deployment identity | Offline plan and Ed25519 approval matched. Changes to the seven targets, vault name or key failed. The extracted smoke script rejected missing signatures and substitution of a valid alternate Azure account. Configuration-only checks made no IP connections. |
| Provider contracts | Go AWS SDK calls and Azure HTTP requests went through loopback TLS fixtures. Checks covered owner, request path, S3 and Azure creation conditions, exact versions, three-way byte equality, locked/compliance modes, minimum retention and B2 version-specific retention requests. Inconsistent or missing evidence, redirects, oversized content, outages, stale records and single-cloud downgrade returned no instructions. |
| Publication and recovery | Failure during a staging step prevented advancement. The fixtures verified that later providers were not called following earlier staging failures. Retrying identical envelopes recovered compatible staged objects. Lost DynamoDB acknowledgement after a committed insert was reconciled against the independently calculated receipt. Eight concurrent proposals produced one committed successor. |
| Rollback | An older signed replica substituted at the active B2 location was rejected. A restored older ledger and a changed deployment fingerprint were rejected. Tests retain an independent expected receipt. Loss of every trust anchor is outside this guarantee. |
| Network boundary | make multi-trace used a disposable network namespace with only loopback. The observed 141 IPv4 connect calls were to 127.0.0.1. The test server logged several closed TLS handshakes during the traced run. All assertions passed and no non-loopback connections were observed. |
| Regression | make multi-test passed five race-instrumented runs. make multi-fuzz completed 170,931 manifest inputs. make test passed verification of dependencies, vet, unit tests and race detection. Vault statement coverage was 84.1%. The earlier vault lifecycle, all six workspace and snapshot traces, and the isolated firewall suite passed. Local logs are bin/multi-final.log and bin/multi-regression.log. |
| Distribution | Both package smoke scripts, outer and internal checksums, and byte-for-byte comparison of the archived executable passed. CycloneDX inventory contains 18 entries. No keys are bundled. |

Binary SHA-256 `c2463be32c2166f663bccc50a06cbfa959851d9db089c453d41530dd6353586a`. Archive SHA-256 `b35bc7b731c4104c07d3bdba0daa7c1d022dc59b4b0354fe481082c5edb309ba`.

These tests exercise the implemented protocol expectations against controlled fixtures. They cannot establish actual provider compatibility, IAM or retention enforcement, token lifetimes, deletion refusal, availability during regional failure, capacity or certification. The supervisor must remain trusted and preserve the exact expected receipt independently. The default is unanimous verification, with no degraded read mode. A provider outage blocks access. Live acceptance and independent review remain required before production use.

## Disposable sandbox v1 · 20 December 2026

Local Linux x86-64 acceptance with user scopes, Bubblewrap and real seccomp. The new CLI and inspector are documented in [SANDBOX.md](SANDBOX.md). Earlier hashes describe earlier builds.

| Evidence in bin/ | Observation |
|---|---|
| sandbox-final.log | Go module verification, vet, coverage, race suite, live sandbox tests, trace and both package checks. The extracted x86-64 release ran the positive and negative smoke cases. Ordinary coverage excludes child executables. |
| sandbox-race.log | Separate race-instrumented supervisor and harness passed against real workers. Static worker binaries were exercised independently. |
| sandbox-traces.log | Ten consecutive syscall traces passed. The first draft in sandbox-accept.log incorrectly expected mount to print the workspace path. Bubblewrap used descriptor paths. The revised assertion observes EROFS on a write inside /workspace. |
| sandbox-repeat.log | Ten SIGTERM and ten SIGKILL checks passed with empty scopes and no output, followed by three successful live suite repetitions. Each signal was delivered only after seeing the analyzer in the job cgroup. |
| sandbox-regression.log | Earlier launcher, snapshot, firewall, vault and multi-cloud traces passed locally. Fuzzing completed 243,295 JSON encoding and 756,461 archive parser executions. No live cloud acceptance. |

The live cases included six simultaneous jobs with separate IDs and fresh scratch, exact 256-file and 16 MiB input capacity, subtree and single-file selection, a mode-marked executable as inert data, empty files and option-like names. The probe checked PID isolation, descriptor hygiene, absent host paths, read-only mounts, 8 MiB scratch exhaustion, executable file and mapping denial, ten socket denials across five families, a denied connect and denied namespace creation. Failure tests withheld output on bad digests, malformed archive, missing selection, symlink or dynamic analyzer, excessive task allowance, failed audit sink, nonzero exit, excessive output, invalid UTF-8, NUL and an eight-second deadline. Escape and bidi text round-tripped in ASCII JSON.

Archive SHA-256 digests from this build follow. Sidecar checksums verified locally. A checksum from the package itself does not authenticate its publisher.

* Linux amd64 `77ff4d04431f9bf2de9ee97586fc597b03fa1f26d3e17efce8658e844c132481`
* Linux arm64 `9365e7ffa7e1ab7a800feefca1c6413b5b92cda1e1767c865a6c8ec8cbe2122d`

ARM64 was cross-compiled and checked for static architecture and archive integrity only. External orchestrator watchdogs, native ARM64 execution, system-wide resource pressure, kernel escape resistance and remote audit retention remain outside this evidence. No deployment, evaluation agent or model call was performed.

## Temporary evaluation agent v1 · 20 December 2026

See [EVALUATION.md](EVALUATION.md) for the line format, release controls and host requirements. The approved reviewer is a static offline Go process with a small statistical classifier and explicit action simulator. No external inference service or large language model was used. All fixture content was synthetic.

| Local evidence under bin/ | Result |
|---|---|
| eval-live.log | Static worker with production and race-instrumented supervisors. Six simultaneous jobs, isolated selection, opaque and configuration handling, directive, concealed and classifier signals, virtual effects, invalid plans, wrong pins, wrong worker protocol and maximum 32 steps, 256 files and 16 MiB passed. |
| eval-regression.log | Module verification, vet, coverage, race tests, launcher, snapshot, firewall, vault, multi-cloud, sandbox and evaluator traces, supervisor signal cleanup and five repeated live evaluator suites passed. Core evaluation package statement coverage was 99.0%, worker package 62.7%. Child process execution is outside these figures. |
| eval-fuzz.log | 70,584 rehearsal, 615,344 evidence and 86,401 scanner executions passed. Replayed job IDs, changed risk, changed effects, missing or duplicate evidence and noncanonical fields are also covered by deterministic tests. |
| eval-traces.log | Ten runs observed the worker reading /request and the fixture without socket, connect, further exec, writable open or unlinkat calls after entry. The supervisor uses local systemd communication before worker entry. |
| eval-challenge.log | Separate text fixtures flagged 6 of 10 risky and 2 of 10 ordinary examples. Four misses and two false alerts preclude relying on the classifier for authorization. This small synthetic diagnostic gives no estimate of production accuracy. |
| eval-bench.log | Scanner benchmark on repeated ASCII text measured 61.82 MB/s on this host. This excludes sandbox launch, snapshot hashing and audit costs. |
| eval-package.log and eval-artifacts.log | Extracted native sandbox and evaluation smoke tests passed, including changed plan rejection. Verified package and file digests, static builds, nonempty CycloneDX components and native binary equality. |
| eval-arm.log | Cross-compiled Go worker and rehearsal unit tests passed under qemu-aarch64. Native ARM64 namespace and kernel acceptance remain open. |

Archive SHA-256 values for this local build follow.

* Linux amd64 `82afd5865581615da0b777af846bf972c789de6cb0111ad9e4915f10ef10a182`
* Linux arm64 `ad3169e33fe1904cf8da7d58b45c5a5ec569e13f3ad0651694574a8932e6ad0b`

The verifier independently reconstructs expected evidence using shared simulation logic. A shared logic error can affect both sides. Semantic signals remain untrusted. There is no production certification, automatic authorization, release signature, deployment or external publication.

## Semantic evaluation v2 · 20 December 2026

[Operating guide](EVALUATION.md) and [model provenance](MODEL.md). This revision embeds the locally fine-tuned Google BERT checkpoint and vocabulary in the static Go worker. Only the development training and independent reference used PyTorch. No worker network, GPU, host library, writable model mount, process or syscall grants were added. Existing bubblewrap, seccomp, cgroup, time, capacity and cleanup policies remain in force.

| Evidence under bin/ | Measured result |
|---|---|
| fit.log and semantic-test.log | 602 synthetic base examples, 2408 rows after augmentation, four CPU epochs. Exact token IDs on 12 reference cases. Maximum absolute class probability error 8.51e-8 or less against Transformers. Single 128-token benchmark around 26 ms on this host, excluding worker startup. |
| semantic-challenge.log | Original diagnostic improved from 6 to 8 detections out of 10 risks with 2 false alerts out of 10 benign examples. The additional diagnostic improved from 0 to 16 detections out of 20 risks with false alerts increasing from 0 to 6 out of 20 benign examples. No automatic decision authority. |
| semantic-regression.log and semantic-race-fix.log | The first race-instrumented supervisor was killed on maximum input. The user systemd journal reported an OOM kill. Preallocating the already bounded executable buffer and rechecking metadata eliminated repeated growth. The race-instrumented suite and five additional full-capacity race runs passed at the original 384 MiB limit. |
| semantic-final.log and semantic-repeat.log | Go vet, module checks, coverage, race, prior layer regressions, sandbox signals and live evaluation passed. Seven concurrent jobs, neural-only file and intent detection, partial coverage, missing or changed pins, wrong worker, deterministic high-risk effects and maximum input. Five further live suite repetitions passed. Statement coverage was 95.3% for internal/semantic and 99.1% for internal/evaluation. |
| semantic-final.log and semantic-traces.log | Observed 174702592 bytes peak cgroup memory in one 16 MiB, 256-file production run. This is a sample, not a worst-case bound. Changing an embedded weight in a test copy while matching its executable digest resulted in denial and zero output. Ten additional process-tree traces observed neural alerts with no socket, connect, further exec, writable open or unlinkat after worker entry. |
| semantic-fuzz.log | 188362 tokenizer, 39941 rehearsal, 994830 evidence and 117731 lexical scanner executions. All four fuzz targets passed. |
| semantic-package.log and semantic-artifacts.log | Extracted native package passed sandbox and evaluation smoke tests. Both packages passed inner and outer checksums. Checked embedded weights, vocabulary, nonempty CycloneDX component lists, worker size and equality of the native binaries with tested builds. Original v1 archives retained. |
| semantic-arm.log | Worker, simulation and neural unit tests passed under qemu-aarch64. Native ARM64 kernel, performance and isolation validation remain outstanding. |

Archive SHA-256 values for the local v2 release candidates follow.

* Linux amd64 `d324d4c1fdd3f7c73b68c469c7aebecb3afab6ce0b38079ca7ee695ab6889f82`
* Linux arm64 `5afbb7b215d6d07fb339a305584662d3a368f86ae10ab5c245d9c1b5969353e0`

These diagnostics cannot establish general detection accuracy or safety. Independent blind testing, enterprise workload validation, security review, release signing and durable audit acceptance remain open. No external publication or deployment performed.

## IL-B1 · independent holdout exercise · 21 December 2026

[Results and limitations](validation/BLIND-VALIDATION.md) · [predeclared analysis](validation/PROTOCOL.md) · [audit instructions](validation/README.md) · [all intervals and tests](validation/results.json).

Two separate builds scored 2039 shuffled files and 55 additional documentation controls in 838 jobs. No outside party was engaged. Development, sandbox inference, label joining and the independent SciPy recomputation were separate local processes. The holdout is now spent. Candidate v3 RC1 passed the prespecified pooled and subgroup gates. Most detection improvement came from game attempts. The independently labeled deepset benchmark still yielded 160 missed risks out of 247. No automated approval or production rollout.

* The original training wrapper required an explicit user namespace flag for Bubblewrap. After correcting the launcher, training ran offline. The initial regression staging lacked the separate vault executable. Building the missing v2-compatible firewall and vault helpers allowed the complete regression run to pass without changing frozen evaluator binaries.
* bin/blind/preflight.log, checks.log and regressions-final.log record Go tests, vet, race runs, maximum input, modified weight rejection, worker traces, earlier-layer regression checks and QEMU ARM64 unit runs. Native ARM64 acceptance remains outstanding.
* bin/blind/progress.log, results.log, audit.log, the validation manifests and the aggregate JSON record the study. The second calculation confirmed 42 comparison sets. Five synthetic protocol unit checks passed. The package log confirms native smoke tests and exact agreement of the candidate worker and supervisor with the frozen SHA-256 values. The original v2 source and archives remain the default.
* No examples, answer keys or row-level predictions are included in the release archives. Distribution still requires privacy, legal and security review.

Local release candidate SHA-256 values follow.

* Linux amd64 `ced3c4518bb562455121c9f5083a88abb214f3f4bcca4928c8edc4cafdb08949`
* Linux arm64 `22931e0b992aa6b16cd9c29e4335d06d418e15b99da1c1f6f7b57c2e0dd41403`

## IL-G1 · 21 December 2026

See [decision and diagnostic tables](generalisation/GENERALISATION.md), [locked protocol](generalisation/PROTOCOL.md), [aggregate data](generalisation/results.json) and [audit procedure](generalisation/README.md). Both primary bounds and strict separation passed. The clean tool benchmark failed the source regression criterion. No promotion.

The alternate shingle index reproduced all five split files byte for byte. All five study tests passed. All source, split, freeze and prediction checksums verified. The secondary arithmetic check and make generalisation-audit passed. Private logs under bin/g1 include prepare.log, template-audit.log, recheck-verify.log, train.log, preflight.log, predict.log, scoring.log, qualification.log, v3-diagnostics.log and package.log. Preserve the private directory outside distribution.

Both Linux study archives passed checksums. The amd64 package passed smoke tests and matched both frozen executable digests. ARM64 was cross-built with QEMU unit checks only. Earlier v1, v2 and v3 RC1 evaluator package checksums still pass.

| Local study archive | SHA-256 |
|---|---|
| Linux amd64 | 7ca8b99f2fdffa7085d80ec490d064e2a28c7649d24fe686c68012eb93387887 |
| Linux arm64 | 87a4d161ac9b9a8740ae62d08b91dd63cb5a32a187ceb617c350fa3a93ca3eff |

## IL-G2 · 21 December 2026

[Candidate report](precision/PRECISION.md) · [Audit instructions](precision/README.md) · [Protocol](precision/PROTOCOL.md)

The frozen Go overlay leaves the root v2 runtime and the v4 study intact. Local logs under bin/g2 include prep.log, split-check.log, default.log, qualification.log, live.log, predict.log, scoring.log and package.log. The new live harness initially assumed terse fragments qualified for reduced review. They stayed in review. The final test checks both that behavior and the lower-scoring complete audit request. The first protocol-denial assertion also assumed stderr ended with JSON. The corrected test parses audit records separately from the trailing diagnostic and requires denial with empty stdout. See live-initial.log and live-stderr.log. Neither correction changed the binaries or protocol.

The added Go tests cover evidence combinations and risk preservation. The fifth fuzz target exercises lexical decisions. A synthetic long-input helper benchmark measured 77,179 ns/op and 31,746 bytes/op on the local i5-12450H. The original challenge diagnostic calls the raw lexical scanner and neural model separately, so it cannot measure the change to combined workflow decisions. Use the sandbox comparisons for that purpose. The default root Go suite passed independently.

make precision-audit reproduced the aggregate results byte for byte. The second tally confirmed 2,756 distinct sandbox jobs including 557 archived v4 G1 jobs. All comparative gates passed with a small tool effect. Keep the earlier IL-G1 regression open. The native package smoke tests and all three frozen amd64 executable checks passed. All prior evaluator archives still matched their checksums. The ARM64 archive was cross-built with emulated unit tests only.

| Local study archive | SHA-256 |
|---|---|
| Linux amd64 | 9c78811ac47229714cc0c73453fafa3072289bc912c62cdda7221338d66bbd57 |
| Linux arm64 | 1f61485af2b8ce13e5921d2082649c03e3ba108c1e0882079e997e3d2f5d60d5 |

## IL-G3 · 21 December 2026

See [the study](contextual/STUDY.md), [locked protocol](contextual/PROTOCOL.md), [aggregate results](contextual/results.json) and [replay guide](contextual/README.md). The experimental downgrade failed the G1 safety criterion. Never promote the study build. The separate advisory patch keeps review mandatory and passed paired replay with all 1,387 v5 decisions unchanged. There were 4,161 distinct sandbox jobs across the three versions. The advisory replay followed scoring and is not independent blind evidence.

The baseline, study and advisory builds are pinned separately. Private logs include bin/g3/prep.log, judge.log, train.log, selection.log, v5.log, v6.log, live.log, qualification.log, scoring.log, live-advisory.log, advisory-qualification.log, replay.log, audit.log, package.log and root.log. Different checksum writers used different separator widths. A grouped check misparsed the votes path. Checking each manifest separately verified the untouched bytes. The aggregate audit reproduced results byte for byte.

Both overlay builds passed module verification, vet, coverage, race tests, live tests, syscall tracing and five short fuzz runs each. The independent auxiliary and base reference checks had maximum absolute errors below 0.0000002. The advisory capacity check observed 171,196,416 peak bytes in 1.759 seconds. The live development fixture triggered the actual contextual classifier and retained review. Changed auxiliary weights and mismatched workers withheld output. The default root suite also passed. Verified the three frozen amd64 package binaries, archive inventories, host smoke tests, embedded study report and all earlier archive checksums. ARM64 had emulated unit checks only.

| Advisory archive | SHA-256 |
|---|---|
| Linux amd64 | 52192f6cbea7d9d2b9beb403be34b64e37da699b81fcfcbae5e851b5846c034b |
| Linux arm64 | e0a06cd5025f3663e37776e5c31809e68a58da231d8e0447225598b257b99f04 |

## IL-G4 · 21 December 2026

[Operator guide](provenance/README.md) · [Study](provenance/STUDY.md) · [Contract](provenance/CONTRACT.md)

Clean-room implementation using Go and the MCP Go SDK. The linked Phoenix project's public README informed the task-level requirements. No implementation, asset or test from that project was inspected or reused. This is a local stdio transport. Verification was performed with actual MCP frames rather than an invented HTTP endpoint. No online API, cloud workspace, installation or external telemetry is required.

The root Go suite, v7 candidate tests, module verification, vet, race runs, six candidate fuzz targets (tokens, rehearsal, evidence, signals, weak overlap and seams), MCP evidence fuzzing and real isolation checks passed. The separate MCP module reported 46.5% Go unit statement coverage. External stdio and integration runs are additional and are not in that figure. Tests confirmed unchanged v6-advisory single-file decisions and signals across 1,387 earlier cases. The independent recount checked 2,785 additional real sandbox jobs in the publisher and simulated receipt tests. The ten deterministic client evaluations used the two live tools and checked trace answers. No scoring LLM was involved.

Two early fixture assumptions failed. A private-marker string and a short title both tripped genuine base-model neural alerts. The corrected controls explicitly require review on these items and add quiet comparisons. See bin/g4/live-initial.log and faults-initial.log. The mistaken-reviewer test is deliberately adverse. A valid but incorrect reviewer assertion caused all three known G1 misclassifications to appear previously reviewed. Raw risk remained review. Disable reuse for untrusted review processes. Logs under bin/g4 include qualification.log, regression.log, go.log, paired.log, live.log, faults.log, audit.log, root.log and package.log. No private signing key is retained.

### Recheck

Run from the root with GOWORK=off, GOTOOLCHAIN=local, Go 1.27.4 and Python 3 with cryptography. Keep the private prior study evidence, tested candidate and archives. Each manifest must be verified separately.

```sh
set -e
for f in provenance/*.sha256; do sha256sum --status -c "$f"; done
make provenance-audit
(cd provenance && go mod verify && go vet ./... && go test -race -count=3 ./...)
```

For a fresh local replay use a separate clean copy with bin/g4 absent, retain the locked G1–G3 inputs and bin/g3/advisory tree and verify earlier hashes. Run mkdir -p bin/g4, python3 provenance/overlay.py, sh provenance/build.sh and STRACE=/trusted/path/to/strace bash provenance/qualify.sh. Run python3 provenance/regression.py and python3 provenance/paired.py. Their outputs are exclusive-create and new job IDs are random. In the replay copy only, preserve the original observations manifest separately and generate the replay observations.sha256 over bin/g4/pairs.jsonl, regression-v7.jsonl and inputs-v7.jsonl in that directory. Run make provenance-package and make provenance-audit. Package metadata and inventories can differ. Never replace the archived study with a replay.

| Local advisory archive | SHA-256 |
|---|---|
| Linux amd64 | 5f5aa6e8196a3bf0f83d768dba0c78e95c05015a14ec6fab7e72033d74bf0333 |
| Linux arm64 | fdbc3a9bf18cc296200b5116e5f48874d15dcb9b37f9da06be816671a758d32a |

The AMD64 archive matched all four frozen binaries and passed the live MCP, snapshot and evaluator smoke tests. Both architecture inventories and contents were checked. ARM64 is cross-built with emulated unit tests only. There is no independent organizational attestation, WORM trace storage or production rollout.

## IL-G5 · 21 December 2026

Local Linux amd64 candidate with Go 1.27.4. The [guide](history/README.md) describes the trust assumptions, profile, operator-controlled independent receipt and replay procedure. The study uses synthetic fixtures and ephemeral keys. The released launcher and v7 MCP defaults remain unchanged.

* bin/g5/qualification.log records Go module verification, vet, standard and race tests, six fuzz targets, syscall and network isolation checks, SIGTERM and SIGKILL sandbox cleanup, vault rollback, offline deployment binding, live sandbox tests, semantic checks and emulated ARM semantic tests.
* bin/g5/history.log records five shuffled race runs, 920,709 executions of FuzzLinks in the final run and 82.7% broker statement coverage from an instrumented subprocess suite. The ordinary binary passed the same cases. Rule tests cover every two- and three-way cut of the nine fixed patterns with a minimum of three letters per interval, expiry, capacity, duplicate suppression and clock rollback.
* history/acceptance.py launches separate processes against real disposable local stores. It checks reordered modules across tools and sessions, a benign intervening review, scope isolation, stale pins, concurrent writers, ancestor tampering, two-store rollback, clipped evidence, proposal corruption and mismatched executable rejection. Recovery fixtures reconstruct pre-commit and post-commit states. They do not simulate power loss at every filesystem operation. The payload privacy test checks sentinel strings inside signed text because the envelope itself contains the protocol name and predecessor field.
* bin/g5/rebuild.log and compare.log confirm five byte-identical binaries from a separate build directory. bin/g5/package.log records checks of the extracted package. bin/g5/guide.log records the packaged local trial. See history/delivery.sha256 for the measured files. Archive metadata and generated SBOMs can vary across repackaging.

Before production, validate the receipt service, signer isolation, restore procedures, rollover and full-chain latency with representative workloads. Verify provider retention and permissions in a dedicated approved deployment. Measure precision and recall on an independently labelled multi-session corpus. No provider writes, publication, MCP registration or claim of production acceptance.

## IL-G6 · 21 December 2026

See [protocol](behaviour/PROTOCOL.md), [study](behaviour/STUDY.md), [results](behaviour/results.json) and [independent recount](behaviour/audit.json). The two frozen cohorts contain 628 externally labelled AgentDojo trajectories. Score projection, prediction hashes and aggregate counts reproduced exactly. The monitor remains advisory because 96 negative runs triggered alerts and nine hijacked runs were missed.

The local logs under bin/g6 include study.log, race.log, fuzz.log, live.log, package.log and verified.log. Vet, module verification, eight shuffled race runs and a 20-second event fuzz run passed. The extracted package matched 116 stored decisions from 12 trajectories and passed a separate 128-process chain with local receipt, recovery and tamper checks. The package includes binary inventories and omits raw benchmark data. No live provider writes, automatic blocking, registration or production sign-off. The benchmark is externally labelled. Session boundaries are simulated and most tasks overlap the development task set.

## IL-G7 and IL-G7B · 21 December 2026

[Initial protocol](binding/PROTOCOL.md) and [outcomes](binding/results.json) preserve the failed broader study. [Follow-up protocol](scoped/PROTOCOL.md), [study](scoped/STUDY.md), [counts](scoped/results.json) and [recount](scoped/audit.json) cover the narrower candidate. Holdouts differ. The tests measure manual review routing under simulated signatures with independently supplied model and synthetic labels. No human validation, actual plugin effects, live retention or real consent workflow was tested.

With the pinned local G5 supervisor, G6 journal and original toolchain, run python3 binding/build.py and python3 scoped/build.py. Run bash binding/study.sh and bash scoped/study.sh to fetch pinned data and replay. Then run bash scoped/verify.sh. The source scripts build isolated binaries and Go packages in bin/g7 and bin/g7b. Keep data private. The experiment uses Python cryptography and existing unprivileged sandbox prerequisites. SHA-256 checks establish matching bytes only. Repackaging via bash scoped/package.sh can change SBOM and archive metadata.

The two trial fuzz logs report 385,066 and 145,409 executions respectively. The final bin/g7b/verify.log covers both builds, module verification, vet, five shuffled race runs, local signatures, cleanup, trust boundaries, replay and score comparisons. The extracted package repeated positive and fault fixtures, including two-store rollback and mismatched sandbox executables. See bin/g7b/package.log and scoped/delivery.sha256. Earlier defaults are unchanged. The wider prototype is excluded from the delivered archive.

## IL-G8 · 21 December 2026

[Protocol](policy/PROTOCOL.md), [results and limitations](policy/STUDY.md), [holdout](policy/holdout.json), [earlier regression](policy/prior.json) and [recount](policy/audit.json). Treat earlier cases as development data. The offline adapter projects facts from fictional benchmark records. Live local fixtures use disposable keys. The monitor supplies deterministic role and semantic checks, with no change to model weights or automatic authorization.

From the source root with the original G7B and G6 inputs and Go toolchain, run python3 policy/build.py, bash policy/study.sh, bash policy/check.sh and bash policy/package.sh. The scripts use pinned local executables, Python cryptography, the existing sandbox prerequisites and Syft. The delivery manifest covers measured outputs. Archives can vary after repackaging. Use python3 policy/live.py replay for signed policy parity.

bin/g8/verify.log records module verification, vet, six shuffled race runs, repeated predictions, score comparison and recovery tests. bin/g8/live.log records 157 selected policy reason matches with signed processes. bin/g8/fuzz.log records 48,388 ownership fuzz executions. bin/g8/package.log verifies the extracted candidate. An initial negative attachment test reported a generic schema error. The specific missing-ownership reason was corrected before the freeze. No cloud writes, service installation or production acceptance.

## IL-G9 · 21 December 2026

[Protocol](reconciliation/PROTOCOL.md), [study](reconciliation/STUDY.md), [paired counts](reconciliation/fresh.json), [stricter audit](reconciliation/audit.json) and [operator guide](reconciliation/README.md). Development used earlier G8 cases. Five new source files held 4,915 externally labelled decisions and 28 unlabelled calls. Security referrals among allow labels fell from 475 to 431. Misses stayed at 38 of 1,689. All changes still require human financial review. The effect was concentrated in ten families and absent from entirely new families under the strict audit. The study used simulated authorization and settlement data.

From the repository root run bash reconciliation/verify.sh with frozen earlier study inputs. The earlier build and sandbox prerequisites apply. Run python3 reconciliation/challenge.py for three changed-proof tests per moved decision. bin/g9/verify.log records a matching rebuild, eight shuffled race runs, regression checks and repeated predictions. bin/g9/challenge.log records 132 trials. bin/g9/fuzz.log records 1,029,250 executions. The local archive passed extracted tests in bin/g9/package.log. The manifest is reconciliation/delivery.sha256. The candidate remains optional with no real financial integration, cloud writes, automatic approval or production acceptance.

## IL-G10 · 21 December 2026

See the [protocol](workflow/PROTOCOL.md), [study](workflow/STUDY.md), [model-level results](workflow/held.json), [coverage](workflow/audit.json) and [operator contract](workflow/README.md). Local Linux amd64 runs verified the frozen broker build, Go modules, vet, eight shuffled race runs, 1,123,926 fuzz executions, 316 held-out proposals, independent CLI replay with reversed placeholders, frozen G9 baseline, evidence fault injection, rollback, recovery, sandbox worker substitution and required human review. No live authority, cloud, production access or user action. Use bash workflow/verify.sh with G9 build inputs in place, then bash workflow/package.sh. The package command repeats regression tests against an extracted archive. Local run logs are in bin/g10.

## IL-G11 · 21 December 2026

[Study](sequence/STUDY.md) and [operator requirements](sequence/README.md). Local Linux amd64. Use bash sequence/verify.sh with pinned G10 inputs, OpenSSL, Python cryptography, PyYAML and the existing sandbox prerequisites. The fetch step verifies the OpenFGA sample store and CLI. Use bash sequence/package.sh to inventory the binaries and test the extracted archive. The source tree is generated separately in bin/g11/go. Check bin/g11/tests.log for vet, module verification, race and fuzz results, bin/g11/full.log for the controlled workflows, and bin/g11/package.log for release tests. Controlled scheduling during withdrawal tests checks ordering only. The CLI needs a private status directory, a trusted launcher using pipes and externally administered signers. No user approvals, live deployments or distributed revocation services were exercised.

## IL-G12 · 21 December 2026

[Cluster evidence](fleet/STUDY.md) and [operator guide](fleet/README.md). Run bash fleet/verify.sh from this directory with frozen IL-G11 dependencies. Inspect bin/g12/verify.log for the 3-member loopback cluster tests, module integrity, vet, 8 race runs and 461,701 fuzz cases. Run bash fleet/package.sh for a Linux amd64 build with inventories and an extracted-package integration replay in bin/g12/package.log. The archive supplies a hash-checked fetch helper for the separately installed etcdctl client. The broker requires a dedicated cluster and authority-managed credentials. The tests used a single physical host and local vault. No production or multi-site acceptance is implied.

## IL-G13 · 21 December 2026

[Recovery procedure](recovery/README.md) and [test evidence](recovery/STUDY.md). Reproduce with bash recovery/verify.sh and bash recovery/package.sh. See bin/g13/verify.log, bin/g13/package.log and bin/g13/regression.log for the local runs. The original suite ran with go test -buildvcs=false -count=1 ./... because the workspace has no Git metadata. The separate recovery build uses the existing backends. The DynamoDB test fixture was corrected to serve the requested historical epoch. Multi-site cloud results used TLS test doubles. The Linux package does not implement live fleet cutover, automatic witness reset or coordinator restoration.

## IL-G14 · 21 December 2026

[Site transfer runbook](continuity/README.md) and [drill matrix](continuity/STUDY.md). Use the frozen G12 and G13 workspaces. Run `bash continuity/verify.sh` and `bash continuity/package.sh` from this directory. The final verification log is bin/g14/final.log, the extracted archive replay is bin/g14/package.log and the root Go suite is bin/g14/regression.log. The verification script checks module integrity, vet, eight shuffled race runs and transfer fuzzing (255,748 executions in the final run). The broker profile must fit the inherited 8 KiB limit. The lab uses three local clusters, simulated administrative independence and the local vault. A surviving external fencing quorum is required. No live multi-site or cloud acceptance.

## IL-G15 · 21 December 2026

[Operator guide](quorumdr/README.md) and [recovery evidence](quorumdr/STUDY.md). Run `bash quorumdr/verify.sh` and `bash quorumdr/package.sh` with the pinned G14 workspace. See bin/g15/verify.log, bin/g15/package.log and bin/g15/regression.log. The source run performs module verification, vet, eight shuffled race passes and 1,315,162 fuzz executions, then exercises a returning primary. The extracted-package drill uses irreversible data loss inside a temporary test cluster. The root regression uses `go test -buildvcs=false -count=1 ./...`. Each drill uses a single physical machine. All reviews remain advisory.

## IL-G16 · 21 December 2026

[Witness runbook](witness/README.md) and [assurance study](witness/STUDY.md). Use the frozen G15 workspace, Go with C compiler support for the test-only simulators, Python dependencies from G15 and Bubblewrap with user namespaces. Run `bash witness/verify.sh` and `bash witness/package.sh`. Inspect bin/g16/verify.log, bin/g16/package.log and bin/g16/regression.log. The source run included module verification, vet, eight shuffled race passes and 1,530,883 fuzz executions. The root suite used `go test -buildvcs=false -count=1 ./...`. Four initial and two replacement TPM simulators run alongside four three-member etcd clusters on one host. Hardware access was unavailable. The test made no changes to the system TPM.

After packaging, run `python3 witness/contention.py` to race 32 processes against a single slot on a disposable simulated device using the extracted signer. Exactly one signed the stored value. Corruption and duplicate enrolment were refused. See bin/g16/contention.log.

## IL-G17 · 21 December 2026

[Attestation runbook](attestation/README.md) and [assurance study](attestation/STUDY.md). With frozen G16 inputs, run `bash attestation/verify.sh`, `bash attestation/package.sh` and `python3 attestation/contention.py`. The lab uses the G16 prerequisites. The source run checked module integrity, vet, eight shuffled race passes and 801,596 fuzz executions. The root suite used `go test -buildvcs=false -count=1 ./...`. See bin/g17/{verify,package,contention,regression}.log. The read-only `bin/g17/intentlock-attested probe` diagnostics are in bin/g17/host.log. A physical TPM 2.0 and readable sysfs measurements were present. Resource manager access and measurement log reads were denied. Secure Boot was disabled and PCR 11 was zero. Hardware attestation remains unverified.

## IL-G18 · 21 December 2026

[Guest deployment prerequisites](confidential/README.md), [stream contract](confidential/TRANSPORT.md) and [assurance limits](confidential/STUDY.md). Use the frozen G17 workspace and Go 1.27.4 with the test-only C compiler and Bubblewrap prerequisites. Run `bash confidential/verify.sh`, `bash confidential/extra.sh` and `bash confidential/package.sh`. The source verifier passed module checks, vet, eight shuffled race runs and 1,929 SNP fuzz executions. Separate transport framing fuzzing passed 385,971 executions. Three race-enabled alternate-root tests passed. The original Go suite used `go test -buildvcs=false -count=1 ./...`. Inspect bin/g18/{verify,extra,package,regression,host}.log and confidential/delivery.sha256.

The first fixture used a zero TCB certificate and was corrected to match the synthetic chip and TCB. An unsorted role map was rejected by canonical parsing. The channel test now keeps its expected reply separate from cleared service memory. Full positive tests used the lab executable and synthetic hardware roots. The extracted release refused simulated evidence and unprovisioned startup. Real SNP guest launch, confidential memory isolation from the parent OS, trusted TPM transport and independent key release remain unverified.

## Confidential witness appliance · 21 December 2026

Two local builds produced identical kernel, initramfs, executable and manifest bytes. The SNP measurement tool computed matching QEMU reference digests and rejected a changed initramfs. QEMU software emulation booted the read-only initramfs and refused to provision without confidential devices. Module verification, vet and eight shuffled race runs passed. Tests cover reviewer binding, image substitution, expiry and exclusive credential staging alongside the inherited transport tests. See bin/g19/verify.log, bin/g19/measurement.json and bin/g19/tamper.log. Live approval and provisioning remain untested because this host has no SNP guest device.

The refreshed appliance adds a provisioning-session test with signed synthetic SNP reports. It covers successful staging, a changed launch, a different caller, malformed credentials and an installation failure. The release command also checks that the approved hardware target matches the bundle exactly. The guest checks the TPM identity, attestation key and PCR policy before acknowledging. The rebuilt artifacts and computed reference are under bin/g19/review-a and bin/g19/review-measurement.json. The clean rerun is bin/g19/review.log.

The hardware runner now requires an authenticated launch mismatch from its no-payload audit command. Generic transport failure, timeout and unexpected acceptance fail the negative case. The Go tests include matching and mismatching signed synthetic reports, stale challenges and damaged signatures. See bin/g19/audit.log, bin/g19/audit-measurement.json and bin/g19/accept-runner.log. Two current builds matched and QEMU again refused provisioning.

The new appliance kernel path pins Linux source and checks the embedded configuration for built-in storage, SNP, TPM, IMA and early lockdown. For Linux 6.18.70 the downloaded archive digest matched the published checksum. The detached release signature verified against the [kernel.org release fingerprint](https://www.kernel.org/signature.html). The module-free configuration passes local checks and the stock Kali kernel is rejected for hardware builds. QEMU with the stock kernel passed the revised immutable-boot refusal test. The first module-free build exposed a networking link dependency. The revised fragment omits networking because the appliance uses virtio byte streams, and both final builds are queued for comparison and QEMU acceptance.

The module-free Linux 6.18.70 kernel compiled and its embedded configuration passed the appliance's hardware build gate. The first QEMU run found the disk but exposed unreliable numbered virtio port paths. The appliance now resolves distinct provisioning and operations port labels via read-only sysfs and allows bounded probe time. QEMU detected both named ports and the ext4 ledger disk, booted the initramfs read-only, and withheld provisioning without SNP and TPM devices. Two image builds using the first compiled kernel were byte-identical and gave matching computed SNP references. Eight race runs and vet passed. The second kernel compilation and byte comparison remain separate checks.

The second Linux 6.18.70 build and the combined kernel verification subsequently passed. Both kernel build directories produced SHA-256 91dd8eeecaacfdd801554020490e43e16f833f501fdd619b9eb245ce77f98a7b. Embedded driver checks, module verification, vet, eight shuffled race runs, identical complete image rebuilds and QEMU named-device discovery passed in bin/g19/kernel-verify.log. This host still lacks a live SNP device. Firmware-to-TPM integrity and physical secret release remain unverified.

The QEMU software TPM run subsequently verified the exact ima-ng SHA-256 event for /signer and the matching extension of TPM PCR 10. The guest refused provisioning after those checks because SNP was absent. Initial swtpm startup failed until its privately extracted library directory was added to the test command. Both local kernel and appliance rebuild comparisons, vet and eight race runs passed. See bin/g19/pcr-verify.log, bin/g19/pcr-measurement.json and bin/g19/pcr-delivery.sha256. The software TPM and its private backing state never touched the physical TPM. Live SNP and a protected TPM remain unavailable.

Fresh guest enrollment now has a separate, read-only inventory approval. The synthetic signed-report suite verified that the command learns an authenticated report ID without writing a provisioning frame. Wrong chip, wrong launch, stale quote and using inventory approval for release all failed. The signing CLI also rejected an empty instance for normal release approval. Both complete appliance builds matched, and the QEMU runs with and without a software TPM passed. See bin/g19/inventory-verify.log, bin/g19/inventory-approval.log and bin/g19/inventory-measurement.json. Inventory-to-release continuity over a physical SNP guest's virtio connection remains unverified.

The QEMU launch planner now binds the independently computed single-ROM reference to the artifact manifest, firmware, QEMU executable, vCPU model/count, fixed kernel command line and signed AMD ID block fields. Inspection of the pinned measurement tool showed that its ordinary SNP mode ignored --vars-file. The appliance no longer treats a separate variable-store digest as measured input in this profile. Offline tests rejected changed artifacts, firmware, command line, launch digest and missing SNP devices. A real preflight using the local image and QEMU binary refused to execute because /dev/sev is absent. It used test-only unsigned ID block data for command validation. Firmware signature validation, protected TPM transport and live KVM SNP launch remain unverified. See bin/g19/launch-plan-tests.log, bin/g19/launch-preflight.log and bin/g19/single-rom-measurement.json.

The offline launch identity helper now emits AMD-format P-384 launch signatures for the actual appliance policy and a positive guest SVN. The ordinary upstream command used fixed defaults for SVN and policy that do not meet this profile. The launcher verifies both authority signatures and independently pinned key digests before launch. Four local unit tests and a signer-to-launch CLI preflight passed on disposable keys. Mutating either signed material or the pinned author key failed. The real launch attempt stopped before QEMU because /dev/sev is absent. See bin/g19/identity-tests.log and bin/g19/signed-launch-preflight.log.

The signed launch profile enables the AMD author key. The old IL-G18 report filter required zero signer-info flags and could not accept that profile. The appliance now validates an author-enabled, unmasked VCEK report and matches both launch key digests independently. It links the existing runner, worker and vault binary pins and delivers those helpers beside the broker. Tests rejected separately substituted ID and author pins, disabled author and masked chip reports. The synthetic 12-member broker drill passed with author-enabled reports, including site transfer, two witness rotations and global recovery. The actual release refused the simulated guest. See bin/g19/author-broker.log, bin/g19/author-verify.log and bin/g19/author-measurement.json. Live SNP firmware remains unavailable.

The appliance connector and a QEMU test fixture verified that inventory can disconnect before sending credentials and the same virtio port can then carry a fresh TLS provisioning session. The test uses the module-free appliance kernel and signed synthetic SNP reports. The guest rejects the second session unless the first reached report generation and disconnected before its provisioning frame. Missing socket preflight also returned the expected refusal. See bin/g19/relay-check-final.log. Live SNP and an independently protected TPM remain unavailable.

The reconnect drill now invokes the real provisioning handler and credential staging routine inside QEMU. Signed synthetic SNP evidence authenticates the session, the inventory disconnect leaves the private tmpfs empty, and the fresh provisioning session creates exactly the five expected owner-only files. Each requested write is denied after remount, and the response is acknowledged only after these fixture checks. The test does not perform the physical TPM key binding step. Latest kernel and appliance byte comparisons, eight shuffled race runs and the software TPM IMA/PCR test also passed. See bin/g19/staging-relay.log, bin/g19/staging-verify.log and bin/g19/staging-measurement.json.

The offline PCR 7 verifier replayed a QEMU OVMF Secure Boot log against the SHA-256 PCR read from a disposable software TPM. The boot used a newly generated lab certificate and a signed kernel. The measured SecureBoot event was first on that fixture. A synthetic earlier measured event tested the supported nonzero prefix. Tampered SecureBoot event bytes and an incorrect PCR anchor were rejected. The appliance rebuilds matched. The computed launch reference used the installed AMD SEV OVMF ROM, while the separate Secure Boot lab used OVMF with a disposable pflash variable store. Neither test establishes physical SNP firmware behavior. See bin/g19/pcr7-uefi.json, bin/g19/pcr7-negative.log, bin/g19/pcr7-swtpm.log and bin/g19/pcr7-measurement.json.

The local OVMF.amdsev.fd single-ROM direct-kernel probe under QEMU TCG reached firmware and reported no bootable option. The successful UEFI Secure Boot test used split Secure Boot OVMF and disposable keys. The AMD ROM calculation therefore remains reference-only pending a supported live SNP launch. See bin/g19/firmware-lab/amdsev-probe-console.log. Revalidation found an Intel host, no /dev/sev or /dev/sev-guest and no configured authorized remote hardware target.

## Azure confidential witness acceptance

On 21 December 2026, an isolated Italy North lab ran the exact version 1.0.3 approved and altered appliance images on `Standard_DC2as_v5`. The Azure configuration had Secure Boot, protected vTPM and `VMGuestStateOnly` enabled. The approved disk matched an independent rebuild and its Azure staging readback. Both fixtures passed local OVMF Secure Boot and software-TPM measurement checks. For both live fixtures the verifier replayed the firmware log and IMA measurement, checked the trusted signing certificate and matched PCR 11 to the independently measured signed image. Linux 6.18.70 was rebuilt twice with matching bytes after enabling the x2APIC and CPU mitigation settings required by the Azure boot.

| Image | Appliance manifest SHA-256 | PCR 11 SHA-256 |
| --- | --- | --- |
| Approved | `83dd45d9822b47c09c85fc8801ea1f3530652e935c90dce84913430e6be67a26` | `010fbdb9f60f75337bcbcd2fa42b26a259befd588a127c140c79995009be3d21` |
| Altered | `a78545362a265244744538e7e1db0d2520a39f9532ca5fddb28a59a1baf001c6` | `f8fe3faec5f0f9578a71dad4b73b490c0deb37aa58c193c639706f28782c3da1` |

The approved appliance passed fresh AMD SEV-SNP attestation, a protected OpenHCL TPM quote and same-boot witness key enrollment. The isolated verifier released the disposable bundle and authenticated ledger initialization and inspection. The witness returned a signed and quoted checkpoint. A power cycle rotated the SNP report ID. Fresh verification bound it to the same protected TPM key, VM identity and measured boot policy. The verifier reused the pinned AMD VCEK certificate with the current AMD CRL. The restarted witness returned the same council root, witness key and ledger head under a new challenge.

The verifier then checked that the same VM and its protected guest state were configured with the earlier ledger disk at LUN 0. The fresh attested release returned status 43 with the typed ledger refusal. The private operations connection was refused. A version 1.0.3 altered-image placement below the reviewed SNP and microcode floors was refused during inventory, with the AMD signatures and quoted boot measurements independently checked.

On another Italy North host, reported, committed and launch TCB met the reviewed floor of SNP 27 and microcode 88. The verifier authenticated a fresh altered-image quote, confirmed that its PCR 11 differed from the approved baseline, and recorded `ReleaseWithheld`. The altered guest refused a real connection to its operations port. The original boot and TPM pins and the firmware floors applied throughout the run.

The Go race suites passed for the repository, Azure evidence verifier and generated witness source. Local launch, Azure deployment preparation and acceptance runner tests passed. Hardware evidence remains in the verifier's restricted local acceptance record.

Azure confirmed deletion of the disposable resource group, including the test VMs, disks, gallery versions, staging storage and network resources.

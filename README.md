# Oath

![A primary agent stays outside a disposable sandbox. Inside, a smaller offline evaluator reads a verified snapshot and returns an advisory report. Egress and the instruction vault have their own control paths.](assets/intentlock-architecture.png)

Oath is the sandbox in that picture: the small evaluator with no network. It is not a delay on the agent outside. The moat in front of the sandbox is [Lantern](https://github.com/Protocol-X-01/MIRAGE).

**Oath** is the public name of this launcher. It was published as IntentLock. The module path, commands, and environment variables still use `intentlock`. The default evaluator remains v2. A matching receipt annotates `prior_review` and leaves the finding in `manual_review`. Human review stays mandatory. Nothing in the receipt authorizes execution.

A read-only workspace launcher for Linux x86-64. Inspect a directory before trusting it in an editor or agent. The launcher never invokes project commands, imports workspace settings, starts a model or opens an editor. Every result is untrusted data.

## Architecture

The diagram above is the integration. The primary agent stays outside. A smaller evaluator runs inside a disposable sandbox with no network, reviews a pinned snapshot, and returns advice. It does not receive credentials. A trusted integration must enforce tool authorization independently. See the [workspace and witness topologies](ARCHITECTURE.md) and [tested protection boundaries](VERIFICATION.md#protection-regression--21-december-2026).

## Confidential witness execution · IL-G18

The optional [SEV-SNP guest and broker](confidential/README.md) require a hardware report bound to a fresh TLS session before sending protected requests. Witnesses authenticate callers, keep credentials on a private guest memory filesystem and encrypt ledger records. Local assurance tests used synthetic hardware providers and verified release refusal. Live testing on Azure verified protected vTPM enrollment, attestation-gated release, restart and ledger rollback refusal. [Local assurance tests](confidential/STUDY.md) · [Azure witness appliance acceptance](VERIFICATION.md#azure-confidential-witness-acceptance)

## Remote witness attestation · IL-G17

The optional [attested broker](attestation/README.md) checks fresh TPM quotes over each decision against independently approved firmware, Secure Boot, kernel and runtime measurements. A PCR-bound signing policy limits key use on a changed host. [Local tests](attestation/STUDY.md) exercised simulated TPMs, key rotation, recovery and loss of quorum. The physical host was ineligible. This release leaves firmware and device access unchanged.

## Isolated TPM witnesses · IL-G16

The optional [hardware witness broker](witness/README.md) verifies live signatures from three of four isolated signers. Each service checks writes locally and commits its state digest to TPM NV storage. Witness replacement and key rotation require two custodians, the three retained witnesses and proof from a new key. The [local study](witness/STUDY.md) uses TPM simulators, including two membership changes followed by global recovery. Physical hardware and independent host acceptance remain open.

## Global quorum recovery · IL-G15

The opt-in [global broker](quorumdr/README.md) requires three of four independent witness stores for live global decisions. After loss of the primary, two custodians authorize sealing and approve an exact recovery image for a preconfigured spare. The [recovery drills](quorumdr/STUDY.md) test dishonest administrators, conflicting copies, withdrawals and old-cluster fencing. Use fresh profiles. The operator and infrastructure separation still needs production validation.

## Witnessed site failover and failback · IL-G14

The optional [handoff broker](continuity/README.md) transfers an advisory workflow between two sites. A separate global quorum fences the outgoing site and records revocations. Two authorities and three of four witnesses sign each transfer. [Local recovery drills](continuity/STUDY.md) cover failback, a withdrawal during activation and a workflow resumed across sessions. Recovery requires a surviving global quorum and verified backups. Production acceptance remains open.

## Witnessed vault recovery · IL-G13

The optional [recovery tool](recovery/README.md) copies an authenticated history to a fenced site with two recovery custodians and three independent witnesses. The [local drills](recovery/STUDY.md) tested a lost primary, interrupted staging, signed forks, witness rollback and simulated cloud retention failures. A verified copy stays offline until independently cleared. Fleet withdrawal state requires separate reconciliation.

## Distributed workflow review · IL-G12

The [opt-in fleet broker](fleet/README.md) checks independent identity and consent signatures and requires quorum for current workflow receipts and withdrawal status. The [local cluster study](fleet/STUDY.md) covered contention, network partitions, recovery and restart. The test ran on one host with simulated authorities. The broker remains advisory. The default launcher is unchanged.

## Independent consent and revocation · IL-G11

The [optional sequence broker](sequence/README.md) checks an independently signed user approval and fresh permissions for ordered pending changes across sessions. It replays each prefix in the disposable sandbox and checks local revocation before releasing a mandatory human review. The [39 controlled workflows](sequence/STUDY.md) include revocation during sandbox preparation and vault commit, lease expiry and multi-object changes. User intent was simulated. The default launcher is unchanged.

## Pending changes across authorization models · IL-G10

The [optional Go broker](workflow/README.md) combines signed policy decisions and task consent with a sandbox rehearsal. The [held-out study](workflow/STUDY.md) covered edit proposals across 23 sample authorization models. All 172 permitted proposals went to mandatory workflow review. All 144 denied proposals remained in security review. These are controlled authorization tests with simulated consent. No default or execution permission changed.

## Authenticated task and destination trials · IL-G9

The [optional reconciliation broker](reconciliation/README.md) checks signed task, amount, original instrument and remaining balance in an isolated refund rehearsal. The [study](reconciliation/STUDY.md) moved 44 legitimate cases from security escalation to mandatory financial review. Misses remained at 38. Entirely unseen scenario families showed no improvement. No payment or automatic clearance is possible. Earlier defaults are unchanged.

## Policy and information flow review · IL-G8

The [Go policy broker](policy/README.md) checks signed ownership evidence, role permissions, task intent and earlier data exposure before review routing. In the [605-decision holdout](policy/STUDY.md), misses fell from 128 to 3 while false referrals increased from 27 to 38. Keep this optional build advisory. No change to existing defaults.

## Authenticated task and destination trials · IL-G7B

The [scoped Go broker](scoped/README.md) uses a separate grant signer and isolated plan trials to prioritize reviews. The [held-out study](scoped/STUDY.md) moved six allowed file writes into bound review, with no additional misses. The underlying monitor missed 209 of 302 blocked decisions. Keep the build advisory. Existing defaults are unchanged.

## Behavioural correlation · IL-G6

The [optional Go monitor](behaviour/README.md) correlates signed observations across sessions with a dedicated vault. The [held-out study](behaviour/STUDY.md) recorded fewer missed hijacks and more false alarms than two-step resets. Session boundaries were simulated. Keep the monitor advisory. No change to default behaviour.

## Persistent correlation · IL-G5

The opt-in [v8 review broker](history/README.md) joins directive fragments across files, tools and separate sessions in one operator-defined stream. A dedicated signed vault holds bounded metadata. A match or incomplete history forces manual review. The trusted launcher must retain the current receipt independently. [Local verification](VERIFICATION.md#il-g5--21-december-2026) covers recovery and rollback. Cloud retention remains unverified for this candidate. Existing defaults are unchanged.

## Provenance and cross-file review · IL-G4

The separate [v7 local MCP](provenance/README.md) scopes each session to one pinned snapshot. It runs the disposable evaluator before checking for duplicate reviews. The [study](provenance/STUDY.md) preserved raw single-file warnings and found 11 previously reviewed cases among 24 clean alerts with simulated receipts. An incorrect receipt can also mark a real threat previously reviewed. Always honor the risk field. No execution is permitted. Read [verification and replay](VERIFICATION.md#il-g4--21-december-2026) before use. No default change or registration.

The optional Codex connector exposes read-only views of one operator-pinned IntentLock snapshot. A separate Codex permission profile lets the agent edit and test its own workspace while it reviews the captured source. [Codex integration and acceptance checks](provenance/CODEX.md)

The opt-in intake profile screens snapshot files and approved tool results before releasing them to Codex. For durable handoffs, the operator can retrieve an exact S3 Object Lock version and import its verified archive for the mini-agent. [Codex intake and live S3 acceptance](provenance/INTAKE.md)

## Contextual sandbox trials · IL-G3

[Neural trial results](contextual/STUDY.md) cover 288 new tool descriptions and 1,099 earlier positive cases. An experimental downgrade reduced 24 clean reviews to 13 but lost three earlier injection referrals. Only the advisory build is packaged. It adds a second opinion for eligible isolated reads and preserves all v5 decisions. See [trial instructions](contextual/README.md). The root default remains v2.

## Reducing unnecessary reviews · IL-G2

[Study findings](precision/PRECISION.md) compare a separate Go v5 candidate with v4. On 1,496 tool descriptions, reviews fell from 411 to 406. On 989 security control statements, they fell from 50 to 34. No positive case lost an existing referral. Both versions still missed 21 of 510 fresh positives and 144 of 589 earlier positives. The earlier tool-description regression remains open. V5 is for local study only. [Reproduction and audit](precision/README.md) explains the optional lexical evidence field and the independent checks. The default runtime remains v2.

## Generalisation study IL-G1

[Blind results and decision](generalisation/GENERALISATION.md) compare v4 study 1 with v3 RC1. Missed indirect injections fell from 331 to 144 of 589. Benign security referrals fell from 250 to 239 of 642. Clean tool-output referrals rose from 10 to 25 of 148, exceeding the regression limit. Keep v4 isolated for research. The default remains v2. See [audit and reproduction](generalisation/README.md).

## Blind validation and v3 review candidate

[Study findings](validation/BLIND-VALIDATION.md) compare the frozen v2 release with a separately built candidate on 2039 blind cases. [Reproduction and audit](validation/README.md) covers the evidence and build commands. The candidate improved pooled performance but missed 160 of 247 risks on the mixed-label benchmark. Keep human review. The default worker remains v2.

## Temporary evaluation agent v2

[The evaluation guide](EVALUATION.md) covers a one-use offline Go reviewer for pinned plans and verified snapshots. It runs [local BERT inference](MODEL.md) in the sandbox, simulates explicit effects and returns advisory evidence. Incomplete semantic coverage triggers review. It cannot approve actions. Run `make eval-test`, `make eval-race`, `make eval-fuzz` and `make eval-trace` for validation.

## Disposable sandbox

[The sandbox guide](SANDBOX.md) covers running a pinned static analyzer on a verified selection inside a one-use Linux environment. The supplied inspector performs offline inventory. Run `make sandbox-test`, `make sandbox-race` and `make sandbox-trace` for native checks. The ARM64 package is pending native validation.

## Multi-cloud instruction vault

[The multi-cloud guide](MULTICLOUD.md) covers independent checks across AWS S3, Azure Blob Storage and Backblaze B2. The supervisor requires an approved deployment, the external receipt, the separate DynamoDB ledger and all three verified replicas. Run make multi-test, make multi-trace and make multi-fuzz for isolated checks. The packaged offline preflight makes no cloud calls. Live provider acceptance remains open.

## Signed instruction vault

[Vault operating guide](VAULT.md) covers offline signing, exact checkpoint receipts, local testing and the S3 Object Lock compliance backend with a separate DynamoDB ledger. Use the standalone binary from a trusted supervisor. No automatic promotion of agent or workspace content is provided. Local mode cannot guarantee physical retention.

```sh
make vault-test
make vault-trace
make vault-fuzz
make vault-package
```

The syscall trace needs strace. Packaging needs Syft. The SDK integration suite uses an isolated loopback TLS fixture and synthetic role credentials. It requires no AWS account.

## Firewall

The separate [intentlock-fw command](FIREWALL.md) handles one operator-approved public HTTPS fetch or launches an approved static worker offline. The shipped policy contains zero grants. The workspace reader and snapshot commands remain network-denied. This is an opt-in execution path and has no effect on existing agents or host traffic.

```sh
make build
./bin/intentlock-fw check "$PWD/deploy/egress.policy"
```

Run make network-test for the isolated TLS lab, make network-race for its race-instrumented variant, make firewall-trace for syscall checks and make firewall-fuzz for the policy parser. The network lab requires unprivileged user, network and mount namespaces, iproute2, mount and Bubblewrap. The trace target additionally requires strace. The lab uses disposable loopback addresses only. Build a local, unsigned firewall archive with make firewall-package and Syft after testing.

## Quick start

Build only from the trusted IntentLock source directory. Use a normal unprivileged account and a trusted terminal. Stay outside the workspace being inspected.

```sh
cd /home/protocol-x/intentlock
make build
./bin/intentlock list "$PWD"
./bin/intentlock list "$PWD" tests
./bin/intentlock read "$PWD" README.md
```

Replace "$PWD" in the last three commands with the absolute project directory. Supply relative paths as literal quoted arguments. Avoid shell expansions derived from untrusted text. Each command emits a single ASCII JSON record on stdout or exits with status 1 and a diagnostic on stderr. Treat decoded text, paths and file names as hostile. Never evaluate them or feed them into a trusted instructions channel. A preview may reveal private content to anyone who receives stdout.

- **list** reads one directory at a time, up to 4,096 entries. It includes hidden names, labels links, mount boundaries and special entries, and flags executable mode bits on regular files. Invalid UTF-8 names cause an error.
- **read** requires a specific regular file with one link, up to 65,536 bytes of UTF-8 without NUL. It checks size, link count and change timestamps before and after reading. It never decompresses, renders or interprets the file.
- Relative paths must be valid UTF-8 with at most 64 components and 4,096 bytes. Empty components and parent references are refused. A single dot denotes the directory itself.

## Verified snapshots

See [snapshot commands and limits](SNAPSHOTS.md) for snapshot, verify, snap-list and snap-read. Snapshot creation writes a separate private store. The source stays read-only. Keep the expected SHA-256 ID outside that store.

## Enforcement and assumptions

The operator chooses a canonical absolute workspace below the filesystem root. The launcher acquires the root using openat2 with symlinks disabled. It accepts ext-family, XFS, Btrfs, F2FS, tmpfs and overlayfs roots. Use trusted local storage and mount configuration. Root resolution can interact with automounts and overlay filesystems can have remote backing.

Before enumerating entries or reading workspace files the static binary installs a synchronized seccomp allowlist. For live list and read it permits Go runtime threads, read-only opens and writes to stdout and stderr. All modes block execution and socket creation. Snapshot modes allow writes to a dedicated memory descriptor. Only creation adds a staged disk descriptor, synchronization and a descriptor-constrained publication operation. Filter installation failure stops inspection. The Go runtime may read system configuration during startup. The operator must provide a trusted environment, standard streams, procfs and kernel.

Each path component is pinned with O_PATH and O_NOFOLLOW. The launcher compares mount IDs, rejects unexpected types and reopens the validated descriptor through /proc/self/fd. Names can change during a run. The list and read commands inspect the live tree. Paths in an earlier listing grant no rights to later operations.

Seccomp restricts operations. Descriptor traversal in Go enforces the workspace boundary. The syscall filter alone does not constrain every readable pathname, inherited descriptor or memory mapping. Do not run arbitrary code under this policy. No settings are activated, no disposable home is needed for this reader, and no external editor is protected. A future worker needs separate filesystem and network isolation. A previously activated project may already have changed the host. Filesystem access times may change.

## Verification

Go 1.25+ with golang.org/x/sys v0.44.0, a Linux kernel supporting openat2, statx mount IDs and synchronized seccomp, and standard procfs are required. The race test requires a working C toolchain. See [local verification](VERIFICATION.md).

```sh
make test
make fuzz
make trace
```

The trace check requires strace on PATH or an absolute path supplied through STRACE. The trace script uses synthetic fixtures only. The [threat model](review/threatmodel.md) is a local reference excluded from distribution.

## Copyright

[![Copyright 2026 Protocol-X. Free to use. See LICENSE.](assets/copyright.png)](LICENSE)

Copyright 2026 Protocol-X. Oath was previously published as IntentLock. The owner is unchanged.

You may use Oath, previously published as IntentLock, free of charge. Copying the code, modifying the project, redistributing it, sublicensing it, or selling copies requires prior written permission from Protocol-X. See the [license terms](LICENSE) and [third-party notices](NOTICE).

# IL-G13 · independently witnessed vault recovery

This offline Linux amd64 tool verifies a signed instruction or history vault, exports its original records, restores an exact prefix to one of three approved sites and rechecks the result. The only successful final result is verified_offline with ExecutionAuthorized false. Neither a challenge, a signature, an export, an archive nor a restored ledger permits serving traffic. No automatic failover or repinning occurs.

## Operational boundary

Keep the trusted launcher, policy digest, expected receipt, signing identities and clock outside site administration. The standard vault and G12 commands do not consult this witness set. Deny production workloads direct access to candidate sites. Require a fresh witnessed audit at publication and before any recovery handoff. Freeze writers, fence both old and replacement sites, and preserve the original receipt, signed outbox, withdrawal records, audit logs and incident evidence. Use a separate trusted coordinator to enforce these controls.

Keep the vault signing key, three recovery custodians and four witnesses in separate administrative domains. A single issuer or custodian cannot authorize a recovery. Three distinct witnesses must respond, with at least two distinct custodian approvals first. Any two sets of three among four overlap by at least two members. With at most one equivocating or reset witness, at least one overlapping honest witness remembers the previously accepted chain. That witness refuses shorter or divergent histories. This argument applies to completed witnessed histories and fresh challenges under the same pinned policy. It provides no guarantee for unpublished writes, an earlier unwitnessed tail, a replaced policy, an attacker controlling the verifier or two reset witnesses. Serialize publication and recovery externally. An in-flight challenge cannot establish that no concurrent change occurred.

Use the original vault's secure directory conventions. Absolute directories must be owned by the invoking account with mode 0700. Transfer files and policy.json as private regular files with mode 0400, a single link and no symlinks. Use a filesystem supporting Linux openat2, flock, O_TMPFILE, linkat and directory sync. The archive contains complete instruction text. Restrict access, encrypt transfers and storage, and use immutable off-site copies with independent retention. The tool's local write-once behavior alone cannot withstand privileged deletion. Witnesses require access to the archive. Treat each witness host as sensitive infrastructure.

## Policy and enrollment

Provision the original signed genesis and pin its receipt through a trusted ceremony. Generate distinct keys using the vault keygen procedure in VAULT.md on the separate hosts. Each witness needs a dedicated key directory initially containing only signing.seed. The exact field order for policy.json follows. Replace every placeholder. Use compact Go JSON without a trailing newline.

```json
{"Vault":"ops","Public":"VAULT_PUBLIC","Genesis":"1:DIGEST","Mode":"multi","Sites":[["BUCKET0","OWNER0","TABLE_ARN0","AZURE0","CONTAINER0","B2_REGION0","B2_BUCKET0"],["BUCKET1","OWNER1","TABLE_ARN1","AZURE1","CONTAINER1","B2_REGION1","B2_BUCKET1"],["BUCKET2","OWNER2","TABLE_ARN2","AZURE2","CONTAINER2","B2_REGION2","B2_BUCKET2"]],"Custodians":["C0","C1","C2"],"Witnesses":["W0","W1","W2","W3"]}
```

Use lowercase hex public keys and SHA-256 digests. Site indices are 0, 1 and 2. Each multi site uses the seven-target format and its own signed deployment approval from MULTICLOUD.md. Use only that site's credentials in the operator process. Require separate S3 owners, ledger accounts and AWS regions, unique buckets, Azure accounts and B2 buckets. Verify Azure and B2 jurisdiction, account independence, retention, ownership and denial of early deletion externally. The tool cannot infer administrative separation from names alone. Local drills use Mode local-lab and three disjoint pairs of absolute object and ledger paths. No mixed-mode or single-provider fallback is accepted.

Distribute the exact policy bytes and independent digest to all roles. Do not obtain the expected digest from the recovery source. On each witness enroll once. The witness stores the policy digest and one durable anchor per observed revision next to its key. Never reset, clone or roll back a signing directory to regain availability. Monitor anchor continuity externally and back it up separately.

```bash
./intentlock-dr enroll "$policy_dir" "$policy_sha" "$witness_key_dir"
./intentlock-dr export "$policy_dir" "$policy_sha" "$expected_tip" "$archive" 0
```

Export verifies the exact site head, each signed predecessor, every version and retention deadline and the final unchanged head. Its result unwitnessed_export is only a transfer artifact. Keep multiple independently protected copies of the numbered records. No archive is trusted until independently validated. The current limit is 2,048 records and 128 MiB of signed record bytes per operation. Every revision must still be inside its signed lifetime. Plan rollover and test expected latency before reaching these limits. Do not extend signed deadlines by editing records.

## Challenge protocol

Use the coordinator below with action audit for an existing site or restore for a fenced recovery site. Each process exchanges bounded newline-terminated compact JSON. The coordinator emits one challenge, waits for one evidence line and repeats with a new confirm challenge after verification. Preserve both exchanges. The approval window is 120 seconds per challenge. The restore itself must fit the first window. A timeout may leave a valid partial copy.

```bash
./intentlock-dr restore "$policy_dir" "$policy_sha" "$expected_tip" "$archive" 1
./intentlock-dr custodian "$policy_dir" "$policy_sha" "$expected_tip" "$archive" "$custodian_key_dir" "$action" 1
./intentlock-dr witness "$policy_dir" "$policy_sha" "$expected_tip" "$archive" "$witness_key_dir" "$action" 1
```

1. The supervisor relays the exact challenge to independent custodians. Each must verify the task, site, receipt and incident authorization out of band. Send a request containing Challenge with the emitted object followed by Custodians set to null. Each custodian command returns a vote with Key and Signature. Never give the coordinator the private keys.
2. Send the same request to witnesses with Custodians set to an array of two or three distinct custodian votes. Witnesses independently verify their archive copy and refuse to sign until their own ledger is synced. Supply the exact expected action and site on each command line.
3. Return one object containing Custodians followed by Witnesses with the respective vote arrays. Use at least three distinct witness votes. All supplied votes must verify. Signatures are base64 Ed25519 over IntentLock/G13/custodian/v1 or IntentLock/G13/witness/v1 followed by LF and canonical challenge JSON.
4. Repeat for confirm. Check Parent against SHA-256 of the canonical first challenge. Compare the fresh report to the pinned receipt, site, action, policy and locally issued nonces. Accept only after successful process exit. Keep the report in separate protected audit storage. It records a past observation and cannot replace a fresh challenge.

## Failure and return to service

An abort before quorum must leave the destination unchanged. Interrupted staging or an absent second quorum can leave retained records, even a complete but unconfirmed copy. Investigate the cause, retain all evidence and repeat under fresh challenges only against the same expected history. Empty and exact-prefix targets can be restored. A conflicting, damaged or newer target must be quarantined. No record is overwritten or deleted. Recheck the surviving source and replacement with separate audits. Do not assume a failed cloud operation had no cost.

If witnesses split, stop. Preserve every witness directory and signed transcript. Determine the last independently accepted chain and investigate unauthorized signing, key reuse and host rollback. Establish a new trust configuration through an independently approved ceremony only after reconciliation. Never count a reset witness twice or reduce either threshold.

For G12, the vault contains history checkpoints. This recovery does not restore etcd slots, denial markers, pending withdrawal requests or leases. Keep affected workflows suspended. Require independent reconciliation of those records, current authority decisions, external receipts and fencing before a separately authorized cutover. If any cannot be established, keep service paused.

Run bash recovery/verify.sh from the source root with Go and Python 3. Run bash recovery/package.sh with Syft for inventories and an extracted-package drill. No provider accounts are needed for either command.

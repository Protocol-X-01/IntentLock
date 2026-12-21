# IntentLock multi-cloud instruction vault · release candidate v2

**Three replicas are required for publication and every instruction read.** This profile prioritizes integrity over availability. Loss of any provider or the ledger stops access. There is no silent fallback to two replicas, a cache or single-cloud mode. The existing local and AWS-only modes support their own separate deployments. See [VAULT.md](VAULT.md) for signing, record format, deadlines, ledger requirements and local recovery.

## What is protected

A trusted supervisor fixes the mode, public key, vault name, approved target set and current receipt independently of the storage accounts and the agent. The offline signer approves a deployment and separately signs each exact instruction revision. Deployment approval does not publish anything. Its signature binds the seven target fields, vault name and public key. Use a unique signing key and vault name for each deployment. The same signer can authorize additional deployments. Keep the approval and key pin under change control and retire old approvals externally.

| Independent check | Required evidence |
|---|---|
| AWS S3 | Exact object version, expected AWS owner, matching SHA-256 and COMPLIANCE retention through the signed deadline. |
| Azure Blob Storage | Exact version ID on a version-specific GET, matching bytes, locked immutability policy and sufficient UTC retention. |
| Backblaze B2 | Exact version ID on a version-specific GET and a separate compliance retention lookup for that same file version. |
| DynamoDB | Strongly consistent ledger in another AWS account, conditional insertion per epoch, unchanged head after read. |
| Operator | Independently retained exact epoch and digest, pinned public key, protected clock and approved deployment. |

The three objects contain the same signed bytes. They are not three independent signatures. The DynamoDB row stores an mc1 version manifest with the destination fingerprint and three opaque version IDs in S3, Azure and B2 order. Version pointers are ledger metadata. The receipt authenticates content, not version identities. Replacing a pointer cannot authorize different bytes or reduced retention. If the supervisor, receipt source and ledger all roll back together, this mechanism cannot establish freshness.

## Offline package checks

Check the outer digest against a trusted reference before extraction. Run these commands in the extracted directory. The smoke scripts use temporary keys and synthetic credentials only.

```sh
sha256sum -c SHA256SUMS
./vault-smoke.sh "$PWD/intentlock-vault"
./multi-smoke.sh "$PWD/intentlock-vault"
```

## Plan and authorize

The following Bash commands use placeholders from a trusted deployment configuration. The seven target arguments are positional. Do not supply arbitrary URLs, secrets, connection strings or values taken from a model response.

```bash
set -euo pipefail
umask 077
v="$PWD/intentlock-vault"
targets=("$S3_BUCKET" "$S3_OWNER_ACCOUNT" "$DDB_TABLE_ARN"
         "$AZURE_ACCOUNT" "$AZURE_CONTAINER" "$B2_REGION" "$B2_BUCKET")
"$v" plan-multi "${targets[@]}" "$VAULT" "$PUBLIC_KEY"
```

Check the canonical plan against the approved infrastructure inventory. The table ARN selects the AWS region. Use that same region for S3. Azure accepts a public Azure storage account name and container. The B2 region is its short code, such as us-west-004. Use lowercase DNS-compatible bucket names without dots. Use an Azure container name without consecutive hyphens. For the production signing step, reconstruct the reviewed tuple on the offline signer and use a new private output path.

```bash
set -C
"$v" approve-multi "$KEYDIR" "${targets[@]}" "$VAULT" > "$NEW_APPROVAL_FILE"
```

Inject that single-line signature as INTENTLOCK_MULTI_APPROVAL in the supervisor. The signer must remain offline and should receive no storage credentials. The CLI verifies the approval before creating cloud clients. This approval uses the vault key and a different signing domain from instruction records. It does not implement organizational dual control. Enforce independent review and authorized deployment in the release pipeline.

## Provider preparation

Cloud activation requires explicit approval of data residency, replication costs and retention obligations. No provisioning, shortening, key deletion or rollback operation is included. An interrupted publication may already have created retained copies. Store approved instruction material only. Content is signed and sent over TLS but is not encrypted by the application.

1. Prepare S3 and DynamoDB as described in [VAULT.md](VAULT.md). Use a new ledger partition and an independently protected receipt. Choose dedicated identities for readers and publishers. Deny alternate write routes. Follow [S3 Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html) and [DynamoDB consistency guidance](https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_Query.html).
2. In Azure, provision blob versioning and version-level immutability support before publishing. Grant the publisher permission to create block blobs, set locked retention and read exact versions. Readers need version and retention visibility. Verify that the account returns the version ID and policy headers required by the adapter. See [Azure immutable storage](https://learn.microsoft.com/en-us/azure/storage/blobs/immutable-storage-overview), [Put Blob](https://learn.microsoft.com/en-us/rest/api/storageservices/put-blob) and [Get Blob](https://learn.microsoft.com/en-us/rest/api/storageservices/get-blob).
3. Enable Object Lock for the B2 bucket. Use a restricted application key bound to the correct bucket and prefix. Grant file and retention reads to readers, adding file creation and retention assignment only for publishers. Confirm the region, version-specific reads and read permission for absent keys. See [Backblaze Object Lock](https://www.backblaze.com/docs/cloud-storage-object-lock), [object creation](https://www.backblaze.com/apidocs/s3-put-object) and [version retention lookup](https://www.backblaze.com/apidocs/s3-get-object-retention).
4. Use provider-side encryption, protect decryption keys, prohibit public access and retain all historical versions for the required audit window. There is no automatic renewal. The signed deadline is also the minimum retention deadline. Review each provider's permitted date ranges before publication.
5. The supervisor needs the two independent temporary AWS role sessions from VAULT.md plus INTENTLOCK_AZURE_STORAGE_TOKEN (an Azure Storage bearer token without the Bearer prefix), INTENTLOCK_B2_KEY_ID and INTENTLOCK_B2_APPLICATION_KEY. Supply these only through a trusted secret broker. No interactive login or token refresh is performed. Use different administrators and least-privilege credentials. Never expose this process or its environment to untrusted agents.
6. Restrict outbound connections in the control plane to the approved regional endpoints and trusted resolution. No endpoint overrides, HTTP redirects or environment proxies are used. The single supervisor can see all credentials. Isolate it and monitor provider audit trails independently.

## Preflight and operation

```bash
base=("$v" multi "${targets[@]}" "$VAULT" "$PUBLIC_KEY")
"${base[@]}" check-multi
```

This is an **offline configuration check**. It validates argument shapes, signature binding, credential presence and certain separation rules. It cannot prove token validity, bucket ownership, IAM enforcement or service readiness. Match the returned deployment fingerprint to the authorized plan. Audit events include this fingerprint. Use a protected external collector and alert on stale receipts, repeated denials and uncertain commits.

Use the same signed input and receipt workflow as the single-cloud vault. Only the command prefix changes. All of the following storage actions contact providers.

| Action after the prefix | Operational effect |
|---|---|
| init | Stage the signed genesis from stdin in an empty partition, then conditionally publish. Creates retention obligations. |
| commit PREVIOUS_PIN | Verify the previous revision and its receipt, stage the exact signed successor from stdin and publish it. Creates retention obligations. |
| head | Return verified metadata for reconciliation. Never accept this output as a replacement for the external receipt. |
| audit EXPECTED_PIN | Recheck the complete signed predecessor chain and all versioned copies. |
| read EXPECTED_PIN | Verify the current revision and return the text only if every check passes. |

Staging proceeds in S3, Azure, B2 order with a version-specific readback after each write. The final check reads all three concurrently and compares the earliest retention deadline against the signed instruction. The ledger advances only after all checks pass. An older single-provider checkpoint cannot pass multi-cloud verification. The AWS-only reader refuses the multi-cloud manifest.

## Incident and recovery procedure

- **Interrupted staging.** Stop competing publishers. Keep the original signed bytes, previous receipt and proposed receipt. Check the ledger independently. If no update committed, retry the identical signed proposal against the unchanged previous receipt. S3 and Azure use conditional creation. B2 checks for an existing matching locked version before upload. Only a missing-key response allows upload. A race can create extra locked B2 versions. Orphaned retained versions may cost money.
- **Lost acknowledgement.** Compare the independently approved receipt to the observed head. If the proposed revision won, audit it before promoting the external receipt. Never replace a newer head with a retry or auto-initialize an apparently empty ledger. Conflicting proposals require review.
- **Unavailable or inconsistent replica.** Pause actions. Check identity permissions, clocks, exact versions and service health. Restore access to the original retained version and rerun audit. No automatic deletion, repinning, quorum bypass or reconstruction from untrusted bytes is supported. If exact history is irrecoverable, use independent evidence and a newly authorized vault with a fresh key and name.
- **Migration.** Keep the old signed deployment intact. Audit it with its current external pin. Have the operator reapprove the intended content as a fresh genesis under a different name and key, record both receipts externally, audit the new deployment and switch the supervisor only after acceptance. Revoke the previous execution path. Do not reuse the old partition.
- **Timeouts and capacity.** Provider HTTP timeout is 15 seconds and the CLI deadline is two minutes. Full audit is linear in revision count. Bound retained history per deployment and exercise the expected history size and network latency before rollout. Timeout is a failure, never permission to skip checks.

## Acceptance status

The package was tested locally against synthetic HTTPS servers in a loopback-only namespace with the AWS Go SDK and the Azure HTTP adapter. No production identities, live provider locks, deletion denials, billing, key-management controls or cross-region recovery were tested. Before production, use a separately approved test environment to exercise real locked writes and version reads, retention metadata, denied early deletion, role separation, expiration, retry after each failure point, cloud audit export and restoration. Independently review and sign the release. This archive is unsigned.

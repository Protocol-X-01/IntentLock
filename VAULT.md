# IntentLock instruction vault · Linux amd64

For three-provider operation, start with [the multi-cloud guide](MULTICLOUD.md). The commands below cover the underlying signed format and local and AWS-only deployments.

**Release candidate for controlled evaluation.** A trusted supervisor reads one signed instruction revision by exact receipt. The CLI has no listening service. The live cloud backend requires a provisioned S3 Object Lock bucket and an independently administered DynamoDB table. Local mode is a development and recovery fixture. Its owner can delete files. No production key is included.

## Trust boundary

The supervisor fixes the backend, vault name, Ed25519 public key and current receipt outside the agent and storage domains. Keep those values in independently administered deployment state. A receipt is a numeric epoch and the SHA-256 digest of the canonical signed record, separated by a colon. **Never derive the expected receipt from head on the same request.** If all copies of the current receipt, ledger and objects roll back together, freshness cannot be established.

A signature authenticates the bytes and their scope. It cannot determine whether a policy is wise, enforce its meaning inside a model, or grant a tool permission. Only a trusted adapter should supply the verified instructions to a model, keeping workspace content in a separate untrusted channel. The firewall does not read the vault automatically. Recheck the same receipt immediately before effects and revoke or restart jobs when policy changes. A reader cannot atomically lock an external action.

## Local acceptance

Use a trusted directory, Linux openat2, procfs and a filesystem supporting O_TMPFILE, AT_EMPTY_PATH publication and directory fsync. Check the external package digest from a trusted channel before extraction. From the extracted directory run the following.

```sh
sha256sum -c SHA256SUMS
./vault-smoke.sh "$PWD/intentlock-vault"
```

The smoke script creates disposable fixtures with a fresh signing seed. It signs, commits, audits, reads and rolls back two local directories. Its key is deleted on exit. The script contacts no provider.

The following Bash example creates a separate local trial. It deliberately keeps the receipt in the operator shell for the demonstration only. No AWS configuration is needed.

```bash
set -euo pipefail
umask 077
v="$PWD/intentlock-vault"
trial=$(mktemp -d)
mkdir "$trial/key" "$trial/objects" "$trial/ledger"
pub=$("$v" keygen "$trial/key")
until=$(date -u -d '+1 day' +%FT%TZ)
printf '%s' 'Require a verified task grant before sending data.' |
  "$v" sign "$trial/key" demo genesis "$until" > "$trial/one"
pin=$("$v" receipt demo "$pub" < "$trial/one")
base=("$v" local "$trial/objects" "$trial/ledger" demo "$pub")
"${base[@]}" init < "$trial/one"
"${base[@]}" audit "$pin"
"${base[@]}" read "$pin"
```

For a successor, authenticate the current receipt independently and sign against it. Commit with that previous receipt. Promote the expected new receipt only after matching the returned checkpoint and verifying it with audit. During promotion stale readers fail closed.

```bash
printf '%s' 'Require a current task grant and approved recipient.' |
  "$v" sign "$trial/key" demo "$pin" "$until" > "$trial/two"
next=$("$v" receipt demo "$pub" < "$trial/two")
"${base[@]}" commit "$pin" < "$trial/two"
"${base[@]}" audit "$next"
"${base[@]}" read "$next"
```

Keep sensitive trials out of shared storage. Local key, object and ledger directories must be separate, canonical absolute paths, owned by the running user with mode 0700. Use trusted ancestors and mounts without aliases. Use a dedicated ledger per vault. Files use mode 0400. The CLI stages unnamed inodes, synchronizes them, links without replacement and synchronizes the directory. An exact staged object can be reused. The local ledger checks for gaps and is limited to 100,000 checkpoints.

## Command contract

| Command | Output on success |
|---|---|
| keygen KEYDIR | Creates signing.seed once and prints only the public key as lowercase hex. |
| public KEYDIR | Re-derives the public key for an existing seed. |
| sign KEYDIR VAULT PREVIOUS UTC_UNTIL | Reads the instruction text on stdin and writes the signed record. Use genesis only for the first epoch. |
| receipt VAULT PUBLIC | Authenticates a signed record on stdin and prints its proposed pin. This proves neither commitment nor currency. |
| init | Consumes a signed genesis on stdin. Refuses an existing ledger. |
| commit PREVIOUS | Consumes a signed successor. Requires the signed predecessor and current head to match the operator receipt. |
| head | Returns verified metadata for reconciliation, including expired heads. Never returns text. |
| audit PIN | Checks the active pin, deadline and complete predecessor chain, including old signatures, object identities and retention evidence. |
| read PIN | Verifies the current record and rechecks the head. Only this storage command returns instruction text. It does not traverse old history. |

Prefix the last five commands with **local OBJECTS LEDGER VAULT PUBLIC** or **aws BUCKET OWNER_ACCOUNT TABLE_ARN VAULT PUBLIC**. Use a unique vault name per environment, starting with a lowercase letter and containing up to 63 lowercase letters, digits and hyphens. Input is nonblank UTF-8 up to 64 KiB without NUL. Whitespace including a trailing newline is significant. Use a UTC deadline such as 2028-12-20T12:00:00Z, to whole seconds, in the future and within ten years at signing and commit. That signed date is both the instruction expiry and the minimum retention deadline. Retention may extend beyond expiry. Rely on a protected, monitored UTC clock.

The exact signed input is the Go encoding/json representation of the fixed document fields in declaration order. The full envelope contains the document and the standard base64 Ed25519 signature. Unknown fields, alternate encoding, duplicate keys and noncanonical whitespace fail. A single final LF in transit is stripped before hashing. Use receipt rather than hashing a shell output file. Stdout contains the requested artifact. Storage audit events on stderr include vault, action, mode and receipt, excluding text and private keys. Collect and protect those events and associate them with an authenticated operator. Successful writes to stderr do not prove durable log delivery. Require exit zero and a complete valid response. Discard partial output on failures and reconcile any interrupted mutation.

## AWS compliance deployment

**Publication can create irreversible retention obligations.** No automatic provisioning, expiry shortening, deletion or administrative bypass is included. Use a dedicated test account with approved retention and cost limits before any production use.

1. Provision a versioned, general-purpose S3 bucket with [Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html) enabled. Use a DNS-compatible bucket name without dots. Require encryption, protected key availability, nonpublic access and TLS. Do not store secrets, personal information, tokens or private conversations as instruction text. Records are signed, not encrypted by the CLI.
2. Use a separate AWS account for a single-region DynamoDB table in the same commercial region. Partition key vault is String and sort key epoch is Number. Reserve the attributes digest and version as Strings. Disable TTL and avoid global-table replication for this authority. Protect against deletion and unreviewed restore. The full table ARN identifies the regional endpoint. Use a new partition and a new external trust binding for each environment.
3. Provision temporary role sessions through a trusted secret manager. The object role uses INTENTLOCK_OBJECT_ACCESS_KEY_ID, INTENTLOCK_OBJECT_SECRET_ACCESS_KEY and INTENTLOCK_OBJECT_SESSION_TOKEN. The ledger role uses the corresponding INTENTLOCK_LEDGER_ names. Do not put credentials in CLI arguments or persistent project files. The CLI requires distinct session IDs and different bucket-owner and table account IDs. It does not attest the roles or enforce administrator separation. Use separate reader and publisher deployments. The offline signing host must never receive cloud credentials. Do not run agents with these environment variables.
4. Scope object access to intentlock/v1/VAULT/ in the named bucket. Readers need versioned read and retention visibility. Writers additionally need object creation, retention assignment and current-version read for interrupted staging. Restrict ledger reads to Query and GetItem on the intended partition. Allow PutItem only to the controlled publishing service. Deny delete, table administration, updates, key destruction, policy changes and unapproved alternate access paths. Conditional writes protect cooperating clients. A compromised principal with arbitrary PutItem can bypass client conditions. Preserve the external receipt and independent administrator controls.
5. Publication uses [PutObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObject.html) with If-None-Match *, expected owner, SHA-256, COMPLIANCE mode and an explicit date. It verifies the exact [GetObject version](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html), checksum, bytes, signature, mode and retention before recording the checkpoint. Unversioned or null versions fail. A conditional collision permits reuse only after identical retained bytes and a second version-pinned read. A conflicting proposal may remain locked without becoming active.
6. The ledger uses a strongly consistent, descending [Query](https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_Query.html) with limit one and strongly consistent [GetItem](https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_GetItem.html) for historical reads. A conditional [PutItem](https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_PutItem.html) admits a single writer per epoch. No cross-service transaction exists. Monitor the two-minute CLI deadline and 15-second provider request limit. A long audit can time out and must not be treated as a pass.

## Recovery and acceptance

- **Lost response or storage outage.** Halt use. Compare head with the separately retained old and proposed receipts. If the proposed pin is present, audit it before promotion. If still on the old pin, retry only the exact original signed envelope after confirming no other writer is active. For first initialization, reconcile the ledger directly with its administrator. Missing data must never trigger automatic reinitialization.
- **Expiry.** Publish a successor well before the deadline. An expired version cannot be read as current. A signed successor can still be committed if the old object and its retention evidence remain available. Retain all historical versions and encryption keys for as long as full-chain audits are required. An expired S3 lock can cease to protect old history.
- **Compromise or lost receipt.** Freeze the task domain. Restore independent evidence using trusted backups and operator review. Never choose whichever head happens to be available. If integrity cannot be established, provision a new vault name, signing key and supervisor binding. Preserve old evidence. This release supports one public key per vault and no in-place key rotation. Keep seeds offline with secure backup. An HSM or quorum workflow requires separate integration.
- **Release gates.** Exercise actual IAM denies, retention visibility, attempted early removal in an approved nonproduction bucket, stale restores, operator separation, clock drift, KMS recovery, expiry, load and logging loss. Inspect the SBOM and dependency advisories. Sign and independently review the final package. Local loopback SDK tests establish request and failure-handling behavior only. No cloud account, hardware WORM or TPM has been validated.

# Codex intake contract

The opt-in stdio intake server is the Codex-facing edge of a trusted review profile. It serves selected snapshot files and the result of an optional operator-configured producer. Codex receives approved text and its immutable snapshot version. A denial is an MCP tool error with a fixed reason and no source text.

| Tool | Inputs | Intake |
| --- | --- | --- |
| `snapshot_read` | An exact relative file path supplied for the review | Read one file from the operator's version-pinned snapshot. Submit that exact version and path to the mini-agent before returning text. |
| `tool_result` | Empty arguments | Run the one approved producer with operator-defined behavior. Archive its bounded UTF-8 output under a content-derived version and submit only that result to the same scanner. |

Policy withholds explicit directive and concealed-content findings, protected configuration and unverifiable evidence. Other signals remain advisory. The scanner uses the verifier-confirmed original file digest and matching immutable version for every decision and handles Markdown and XML in the same way as the advisory worker. Keep direct source reads and alternate tool channels outside the Codex profile.

## Configure the intake profile

Build the Linux supervisor, static mini-agent and MCP server in a trusted directory. Keep code, scan pins, the source directory and snapshot store under operator control. Run the mini-agent under the existing user sandbox. Pass the user bus address to the MCP process explicitly when the Codex launcher filters inherited variables.

```sh
umask 077
CGO_ENABLED=0 go build -trimpath -buildvcs=false -o bin/intentlock .
CGO_ENABLED=0 go build -trimpath -buildvcs=false -o bin/intentlock-eval ./cmd/intentlock-eval
go -C provenance build -trimpath -buildvcs=false -o ../bin/intentlock-mcp .
```

In a dedicated Codex profile, deny direct shell reads of the original source, snapshot store and upstream producer inputs. Scope writable access to Codex's working directory. Register the intake connector as the sole route into Codex for these sources. The approved producer is a trusted operator executable launched with a fixed environment and no Codex-supplied arguments. Its approved functionality and any access to networks or sensitive files belong to the operator's runtime policy. The ingest gate controls release of its stdout.

```toml
[mcp_servers.intentlock]
command = "/absolute/trusted/bin/intentlock-mcp"
args = ["serve-intake", "/absolute/trusted/bin/intentlock", "SUPERVISOR_SHA256", "/absolute/private/store", "SNAPSHOT_SHA256", "/absolute/trusted/bin/intentlock-eval", "WORKER_SHA256"]

[mcp_servers.intentlock.env]
XDG_RUNTIME_DIR = "/run/user/UID"
DBUS_SESSION_BUS_ADDRESS = "unix:path=/run/user/UID/bus"
```

To expose `tool_result`, append the approved producer's absolute path, executable SHA-256 and a single result filename ending in `.md`, `.xml` or `.txt` to `args`. Select the file paths for a task from a trusted inventory. The intake connector exposes exact-path reads and screened tool results. Codex's built-in commands and separately configured connectors use their own boundaries.

The tool declares its capture as a write because it publishes a retained archive. Codex can prompt for approval. For an operator-approved producer in an unattended dedicated profile, the approval setting can be scoped to this tool. [Codex tool approval configuration](https://developers.openai.com/plugins/build/plugins)

```toml
[mcp_servers.intentlock.tools.tool_result]
approval_mode = "approve"
```

## Immutable handoff

The local store publishes content-addressed, read-only archive files. The supervisor verifies the selected archive ID and supplies a kernel-sealed, read-only copy to the mini-agent. The IPC plan is sealed separately. During intake the supervisor result must bind the archive ID, approved worker, exact path and file digest before text is released. Local archive replacement or corruption fails verification.

For durable AWS handoffs, upload the exact archive to an operator-approved S3 Object Lock bucket under `intentlock/snapshots/SNAPSHOT_SHA256.ils` with Compliance retention. Independently record the returned version ID and SHA-256. Use a read-only temporary handoff role with `s3:GetObjectVersion` and `s3:GetObjectRetention`. Give its session credentials only to the operator-side reader. The reader requests the exact bucket owner, key and version and compares Compliance mode, the retention deadline and the byte digest before emitting an archive. [S3 GetObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html) · [S3 Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html)

```sh
go build -trimpath -buildvcs=false -o bin/intentlock-handoff ./cmd/intentlock-handoff
bin/intentlock-handoff REGION BUCKET EXPECTED_OWNER VERSION SNAPSHOT_SHA256 RETAIN_THROUGH_UTC |
  bin/intentlock snapshot-import /absolute/private/store SNAPSHOT_SHA256
```

Supply the temporary role session through `INTENTLOCK_HANDOFF_ACCESS_KEY_ID`, `INTENTLOCK_HANDOFF_SECRET_ACCESS_KEY` and `INTENTLOCK_HANDOFF_SESSION_TOKEN`. Use an ISO UTC timestamp such as `2030-01-01T00:00:00Z` for the minimum retention deadline. Check the import result before launching intake with that snapshot ID. The mini-agent receives the locally sealed selection and keeps the disposable sandbox.

### Azure Blob and Backblaze B2

Use the cloud coordinates, exact version ID, archive digest, and minimum retention deadline recorded by the approved publisher. The operator runs one of these commands before starting intake.

```sh
bin/intentlock-handoff azure ACCOUNT CONTAINER VERSION SNAPSHOT_SHA256 RETAIN_THROUGH_UTC |
  bin/intentlock snapshot-import /absolute/private/store SNAPSHOT_SHA256

bin/intentlock-handoff b2 REGION BUCKET VERSION SNAPSHOT_SHA256 RETAIN_THROUGH_UTC |
  bin/intentlock snapshot-import /absolute/private/store SNAPSHOT_SHA256
```

- **Azure Blob** needs versioning and version-level immutability. Set `INTENTLOCK_AZURE_STORAGE_TOKEN` to a short-lived Storage audience bearer token with read access to the selected container. The reader checks the exact version and its Locked policy on the same response. [Azure version-level WORM](https://learn.microsoft.com/en-us/azure/storage/blobs/immutable-version-level-worm-policies)
- **Backblaze B2** needs a private Object Lock bucket and Compliance retention for the approved file version. Set `INTENTLOCK_B2_KEY_ID` and `INTENTLOCK_B2_APPLICATION_KEY` to credentials restricted to the selected bucket and snapshot prefix with file and retention read access. The reader requests the exact file version both when fetching bytes and when fetching retention. [Backblaze Object Lock](https://www.backblaze.com/docs/cloud-storage-object-lock) · [Version retention API](https://www.backblaze.com/apidocs/s3-get-object-retention)

Load cloud credentials only into the operator-side reader process. Launch Codex and the mini-agent from a separate environment without cloud credentials. Keep any local credential files outside the checkout.

### Automatic failover across three providers

The operator publishes the same sealed archive to S3, Azure Blob, and B2, and records each provider's returned version ID. A separate verifier uses its own read credentials and the commands above to retrieve all three exact versions and check the trusted snapshot digest, compliance mode, and retention deadline. The publisher and verifier each sign the same plan after their checks. Keep the two keys under separate administrative control. Configure the reader with their public keys through a trusted operator path.

Write the plan with the fields in the order shown. Set the first replica to the preferred provider. The reader requires all three providers, exact version IDs, the SHA-256 from the caller's trusted job, and a signed retention deadline at or above the caller's minimum. The plan expires within 24 hours and can expire earlier than the archive's lock. Whitespace is flexible before signing. Each signature covers the exact file bytes. Use UTC timestamps with second precision for the deadlines and preserve the Azure version ID exactly as returned.

```json
{
  "schema": "intentlock.handoff.failover.v1",
  "sha256": "<approved-snapshot-sha256>",
  "retain_through": "<minimum-retention-utc>",
  "expires_at": "<plan-expiry-utc>",
  "replicas": [
    {"provider": "s3", "location": "eu-west-2", "bucket": "<s3-bucket>", "owner": "<aws-account-id>", "version": "<s3-version>"},
    {"provider": "azure", "location": "<storage-account>", "bucket": "<container>", "version": "<azure-version>"},
    {"provider": "b2", "location": "us-east-005", "bucket": "<b2-bucket>", "version": "<b2-version>"}
  ]
}
```

In each authority's signing environment, use its Ed25519 private key to generate a raw detached signature. Distribute the signatures and plan to the reader and install the separately trusted PEM public keys. [OpenSSL pkeyutl](https://docs.openssl.org/3.6/man1/openssl-pkeyutl/)

```sh
openssl pkeyutl -sign -rawin -inkey publisher-private.pem -in plan.json -out publisher.sig
openssl pkeyutl -sign -rawin -inkey verifier-private.pem -in plan.json -out verifier.sig
```

Load the reader credentials for the three providers into the operator process. Pass the digest and minimum deadline from the trusted job. Check the pipeline result before starting the existing Codex intake connector.

```sh
set -o pipefail
bin/intentlock-handoff failover "$SNAPSHOT_SHA256" "$RETAIN_THROUGH_UTC" \
  plan.json publisher-public.pem verifier-public.pem publisher.sig verifier.sig |
  bin/intentlock snapshot-import /absolute/private/store "$SNAPSHOT_SHA256"
```

The reader tries replicas in signed order, with up to eight seconds per provider. Timeouts, selected transport failures, HTTP 408, 429, 500, 502, 503 and 504, and an explicit missing-object response for the pinned read permit the next attempt. Authentication, certificate validation, ambiguous 404 responses, lock mismatches, and byte mismatches stop the handoff. B2 checks retention for the same version in a separate call before releasing bytes. Provider decisions go to stderr. Only verified bytes go to stdout. Codex consumes the locally sealed snapshot, so a subsequent provider outage leaves an already-imported snapshot available. [Azure Storage REST errors](https://learn.microsoft.com/en-us/rest/api/storageservices/common-rest-api-error-codes) · [B2 version retention](https://www.backblaze.com/apidocs/s3-get-object-retention)

### Replica repair and approved failback

The operator selects a healthy source and a repair destination from the existing signed plan. Record the SHA-256 of the exact trusted plan file in the job configuration as `BASE_PLAN_SHA256`. Repair rechecks the source's exact version, digest, and retention, writes a new immutable version to the approved destination, then reads that new version back through the ordinary reader. The output is an unsigned proposal bound to the base plan. Import the already-verified fallback to keep Codex working while review is pending.

In addition to the read credentials, supply the destination's narrowly scoped write credentials to the repair process. Use `INTENTLOCK_REPAIR_AWS_ACCESS_KEY_ID`, `INTENTLOCK_REPAIR_AWS_SECRET_ACCESS_KEY`, and `INTENTLOCK_REPAIR_AWS_SESSION_TOKEN` for S3, `INTENTLOCK_REPAIR_AZURE_STORAGE_TOKEN` for Azure, or `INTENTLOCK_REPAIR_B2_KEY_ID` and `INTENTLOCK_REPAIR_B2_APPLICATION_KEY` for B2. Grant the ability to create a new version with immutable retention in the approved bucket or container. The B2 writer uses the Native API and needs `listBuckets`, `readBucketRetentions`, `writeFiles`, and `writeFileRetentions` on the private Object Lock bucket and snapshot prefix. Keep the write credentials out of the verifier and Codex processes. [S3 locked uploads](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObject.html) · [Azure Put Blob](https://learn.microsoft.com/en-us/rest/api/storageservices/put-blob) · [B2 Native upload](https://www.backblaze.com/apidocs/b2-upload-file)

```sh
bin/intentlock-handoff repair "$SNAPSHOT_SHA256" "$RETAIN_THROUGH_UTC" \
  plan.json publisher-public.pem verifier-public.pem publisher.sig verifier.sig \
  "$BASE_PLAN_SHA256" azure s3 > repair.json
```

Review the proposal against the trusted base plan. The verifier independently fetches the proposed version using the single-provider reader, with the same trusted digest and retention deadline. Once both authorities have approved the repair, they sign the exact proposal bytes using their respective Ed25519 keys. Use the same two public keys that verified the base plan. For example, sign the proposal on the publisher's signing system with `openssl pkeyutl -sign -rawin -inkey publisher-private.pem -in repair.json -out repair-publisher.sig`. The verifier repeats the command with its own key and signature file.

```sh
set -o pipefail
bin/intentlock-handoff failback "$SNAPSHOT_SHA256" "$RETAIN_THROUGH_UTC" \
  plan.json publisher-public.pem verifier-public.pem publisher.sig verifier.sig \
  "$BASE_PLAN_SHA256" repair.json repair-publisher.sig repair-verifier.sig |
  bin/intentlock snapshot-import /absolute/private/store "$SNAPSHOT_SHA256"
```

Failback accepts one replacement version at the same approved provider and destination. It checks the base plan's expiry and preserves its minimum retention. The repaired copy is tried first. The other approved versions remain available in their original order if that provider is still unavailable. A missing approval or integrity failure releases no bytes. A running Codex session keeps using its imported local snapshot. Subsequent launches can use the approved proposal while the base plan is valid or issue a fresh, independently approved plan. A repair that times out after upload may leave a retained candidate. Rerunning repair can create another retained version, and each prospective failback still requires its exact returned version and separate approval.

### Continuous health monitoring and automated repair

Run the monitor with the trusted base plan SHA, read credentials for each provider, and scoped repair credentials for the destinations it may repair. Use one monitor per signed plan and reuse its private operator-owned state directory across restarts. The command holds an exclusive lock on that directory. Run it on a local filesystem that supports directory locking and durable file updates.

```sh
install -d -m 0700 /absolute/private/monitor-state
bin/intentlock-handoff monitor "$SNAPSHOT_SHA256" "$RETAIN_THROUGH_UTC" \
  plan.json publisher-public.pem verifier-public.pem publisher.sig verifier.sig \
  "$BASE_PLAN_SHA256" /absolute/private/monitor-state 1m
```

The monitor emits JSON Lines to stdout and checks the exact approved version, digest, and retention on all three providers. Each poll reads the full archive. The interval defaults to one minute and accepts values from 15 seconds to one hour, measured from the completion of the previous round. The monitor stops when its signed plan expires. Start it with a freshly approved plan and its trusted SHA when the job's plan changes.

Two consecutive explicit missing-object responses permit repair. A verified source from the same plan is required and is checked again before writing. Connection failures, ambiguous 404s, denied access, digest mismatches, and unverifiable retention appear as health events and do not trigger a write. An explicit missing response concerns the pinned object read, so a B2 retention lookup failure is treated as unverified. [S3 object errors](https://docs.aws.amazon.com/AmazonS3/latest/API/API_Error.html) · [Azure Blob errors](https://learn.microsoft.com/en-us/rest/api/storageservices/blob-service-error-codes)

The monitor durably records one attempt per signed plan and destination before upload. It publishes an unsigned `<base-plan-sha>-<provider>.repair.json` only after exact-version readback. An existing proposal is reported as `awaiting_approval`. An attempt without a proposal is reported as `reconciliation_required` and suppresses automatic retries across restarts. The operator can inspect that destination for a retained candidate or use the explicit repair workflow after reconciliation. Give the proposal to the independent publisher and verifier before using `failback`. The monitor holds only read and repair credentials and never needs signing keys. While approval is pending, Codex can use another approved pinned replica or an already imported sealed snapshot.

## Acceptance

From the repository root, use a fresh output directory outside the checkout and a working IntentLock user sandbox. Add `--live-codex` to test with the signed-in Codex CLI.

```sh
python3 provenance/intake-check.py /tmp/intentlock-intake-check --live-codex
python3 validation/failover-intake-live.py /tmp/intentlock-failover-check
python3 validation/failover-intake-live.py /tmp/intentlock-monitor-check --monitor
go test -race ./...
go -C provenance test -race ./...
```

The protocol check verifies that restricted content stays out of the reply, scanner-pin mismatch fails closed, identical tool output reuses its version, changed bytes are refused, and archives import only under the correct digest and valid framing. The S3 tests use a mock HTTP endpoint and exercise exact owner and version selection, Compliance mode, retention horizon and byte integrity.

The failover fixture runs the real storage adapters against loopback HTTPS endpoints and the signed-in Codex CLI against the imported snapshot. It keeps S3 and Azure returning HTTP 503 while B2 fulfills the exact-version read and the separate retention request. In the matrix, each provider can succeed after an earlier provider fails. Corrupt, unpinned, expired, or weakly retained handoffs release no bytes, and denied access, redirects, or generic 404 responses stop the sequence. These tests simulate outages without changing any cloud resources.

On 21 December 2026 the monitor fixture kept running during a real Codex session with the S3 pin missing. It recorded one repair attempt, staged one unsigned S3 proposal, and refused failback without verifier approval. Codex used the verified Azure pin and passed the screened file reads, producer checks, and Go edit and test. The provider matrix also verifies automatic repair for each provider, durable suppression of duplicate writes after restart, and continued withholding for ambiguous or unsafe repair conditions. The provider faults and writes in this monitor run used controlled fixtures.

On 21 December 2026, real Codex CLI accepted the clean Markdown and XML files and one approved tool result. It received fixed withholding errors for the two flagged files and a second tool result. Codex also edited a disposable Go workspace and passed its tests. The live profile provided the user sandbox bus explicitly and approved only the named fixture producer tool on each server. The intake path is scoped to this connector and its configured producers.

### Live S3 Object Lock acceptance

On 21 December 2026 in London (`eu-west-2`), a disposable versioned S3 Standard bucket with public access blocked and SSE-S3 encryption held three versions of a 305-byte synthetic archive key. The expected older version had Compliance retention. S3 refused explicit deletion of that version before expiry. The handoff reader selected the pinned version after a newer, different archive was written to the same key. It rejected the changed bytes, a Governance version, an unattainable retain-through deadline, an incorrect expected bucket owner and a null version. The approved bytes matched the pinned SHA-256 and imported into the local store.

Codex then read the clean Markdown and XML from that imported version, received the screened tool result, and completed a Go edit and passing test. Flagged Markdown, flagged XML and a flagged tool result were withheld. The S3 session was scoped to the operator-side process in this test workflow. Codex and the mini-agent consumed the local snapshot through the existing intake and sandbox boundaries.

After the five-minute Compliance window expired, the runner removed the object versions and deleted the bucket. A separate bucket lookup returned HTTP 404.

To repeat the disposable test, use an authenticated AWS CLI and a new local output directory. Review the London rates and confirm authorization to create an Object Lock bucket before running this command. The runner uses a five-minute explicit per-version retention period and cleans up after that period expires.

```sh
python3 validation/s3-intake-live.py /tmp/intentlock-s3-live --live-codex
```

Using AWS London list rates, a planning envelope of 100 requests in each request tier, 1 MiB of Standard storage for a month and 1 MiB of chargeable internet transfer was under $0.001. The test fixture was 305 bytes per version. This is an estimate. [S3 pricing](https://aws.amazon.com/s3/pricing/) · [London AWS price list](https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/AmazonS3/current/eu-west-2/index.json)

### Azure Blob and Backblaze B2 acceptance runner

The runner writes three versions of a synthetic snapshot to a disposable private container or bucket. It expects the live service to deny early deletion, imports only the verified older version, and tests the imported archive with signed-in Codex. The Codex fixture needs a working user sandbox. The runner waits for the five-minute retention window to expire before deleting the versions and the container or bucket. If interrupted, the local `cleanup-scope.json` records the exact resources and retention deadline.

For Azure, create a dedicated Hot LRS StorageV2 account with version-level immutability and blob versioning enabled. Disable public blob access, Shared Key authorization, and soft deletion for the disposable account. The signed-in operator needs permission to write a block blob, apply per-version retention with Set Blob Immutability Policy, and delete expired versions. Blob Data Owner scoped to the disposable account provides these permissions. Supply a local JSON scope with `account` set to `ilhandoff` plus 14 lowercase hexadecimal characters, `group` set to `intentlock-handoff-` plus the same suffix, and `region` set to the Azure region. Delete the dedicated resource group after the container is gone.

For B2, provide a short-lived standard application key through the operator's environment. The runner derives the region from the authorized B2 endpoint. If `INTENTLOCK_B2_REGION` is present, the runner requires it to match. It checks bucket and file capabilities before provisioning. Fixture creation and upload use the B2 Native API. Exact-version reads, retention verification, and deletion checks use the S3-compatible API. The deployed reader only needs the scoped read permissions above. [B2 application key capabilities](https://www.backblaze.com/docs/cloud-storage-application-key-capabilities)

```sh
python3 validation/cloud-intake-live.py azure /tmp/intentlock-azure-live --azure-scope /absolute/private/scope.json
python3 validation/cloud-intake-live.py b2 /tmp/intentlock-b2-live
```

### Live Azure Blob and Backblaze B2 results

On 21 December 2026, Azure Hot LRS in UK South (`uksouth`) and Backblaze B2 in `us-east-005` each held three versions of a 305-byte synthetic archive. Each provider denied deletion of the approved version during its five-minute lock. In each run the reader imported the older, explicitly pinned archive despite a newer version with different bytes at the same key. It returned no bytes for the changed archive, the Azure Unlocked or B2 Governance version, an unattainable retention deadline, or a null version.

Real Codex accepted two screened file reads and one screened tool result per provider. It received withholding errors for two flagged files and one flagged tool result per provider. Both runs completed a Go edit and passed `go test ./...` in the disposable workspace. Only the operator processes accessed the cloud credentials.

After retention expired, both providers allowed deletion of the fixture versions. The runner verified the empty listings and then verified the Azure container and B2 bucket were absent. Azure also confirmed removal of the dedicated resource group.

Before creating resources, the buffered estimates were under $0.002 for Azure and under $0.001 for B2. The estimate allows 1 MiB stored for an entire month and 1 MiB of chargeable outbound transfer per provider, plus 100 requests in each applicable tier. It uses public list rates. [Azure Retail Prices API](https://learn.microsoft.com/en-us/azure/cost-management-billing/retail-prices/azure-retail-prices) · [Azure outbound pricing](https://azure.microsoft.com/en-us/pricing/details/bandwidth/) · [Backblaze pricing](https://www.backblaze.com/cloud-storage/pricing) · [Backblaze transaction pricing](https://www.backblaze.com/cloud-storage/transaction-pricing)

### Live three-provider failover

The live runner stages the same synthetic archive in S3 London (`eu-west-2`), Azure Blob UK South (`uksouth`), and the region returned by Backblaze B2. It creates a newer, byte-different version at each archive key. The production reader verifies every older version and its retention in separate calls before the fixture verifier signs the positive plans. The test uses two distinct local signing keys. Operational deployments assign those roles to independent administrators.

The acceptance-only transport returns HTTP 503 without dialing the selected unavailable provider. Every surviving request uses the production HTTPS transport and a real storage service. The runner exercises these routes.

| Simulated outage | Live fallback |
| --- | --- |
| S3 | Azure Blob |
| Azure Blob | Backblaze B2, including its version-specific retention request |
| Backblaze B2 | S3 |

The runner requires zero archive bytes when all providers are unavailable, when the live fallback returns the newer changed bytes, or when an invalid verifier signature is supplied. In each positive case, real Codex runs against the resulting local snapshot with cloud credentials excluded from its environment. The application workflow checks screened Markdown and XML, one released and one withheld producer result, two withheld file reads, and a passing Go edit and test.

On 21 December 2026, all three services denied early deletion of the approved 305-byte fixture. All three outage routes and rejection cases passed, with Backblaze in `us-east-005`. The intake verifier initially withheld content because the test fixture used hard-linked executables. The corrected fixture used separate executable copies, and all three real Codex workflows passed using the archives from the original live fallbacks. After expiry, both buckets and all object versions were removed, and Azure confirmed removal of the container and the dedicated resource group.

Use the disposable Azure account setup above, AWS CLI temporary credentials, a private B2 app-key file, an authenticated Codex CLI, OpenSSL, and Python with boto3. Review current pricing before starting. On 21 December 2026 the buffered retail estimate was below $0.003 combined, using 100 requests per applicable tier, 1 MiB stored for a full month and 1 MiB of chargeable transfer per provider. The runner uses five-minute per-version locks and verifies removal of both temporary buckets and the Azure container after expiry. Remove the dedicated Azure resource group when the container is gone. [London S3 retail rates](https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/AmazonS3/current/eu-west-2/index.json) · [Azure retail prices](https://learn.microsoft.com/en-us/azure/cost-management-billing/retail-prices/azure-retail-prices) · [Backblaze pricing](https://www.backblaze.com/cloud-storage/pricing)

```sh
python3 validation/provider-failover-live.py /tmp/intentlock-live-provider-check \
  --azure-scope /absolute/private/azure-scope.json \
  --b2-env-file /absolute/private/b2.env
```

Add `--repair` to exercise repair and failback on the same live fixtures. The runner first simulates an S3 outage and keeps Codex on the verified Azure copy while the S3 repair has publisher approval only. It then tests all three repair destinations. Each approved failback must return the exact repaired version after a newer changed version is uploaded at the same key. The verifier independently reads the repaired version before signing, and the runner checks early deletion denial on that version. A separate live Codex launch verifies each returned copy. The loopback matrix additionally covers fallback when a repaired provider remains unavailable.

On 21 December 2026, the live run repaired and independently verified a new version on S3 London, Azure Blob UK South, and B2 `us-east-005`. All three providers denied early deletion of the repaired version. Failback refused publisher-only approval and selected the exact repaired version after verifier approval, even when the latest version had changed bytes. Real Codex completed the screened reads, producer checks, and passing Go edit and test while approval was pending and again after each of the three failbacks. The temporary versions, buckets, Azure containers and dedicated Azure resource group were verified removed after the retention windows expired.

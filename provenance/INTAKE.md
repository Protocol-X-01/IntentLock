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

Supply the temporary role session through `INTENTLOCK_HANDOFF_ACCESS_KEY_ID`, `INTENTLOCK_HANDOFF_SECRET_ACCESS_KEY` and `INTENTLOCK_HANDOFF_SESSION_TOKEN`. Use an ISO UTC timestamp such as `2030-01-01T00:00:00Z` for the minimum retention deadline. Check the import result before launching intake with that snapshot ID. S3 is a durable source for the verified snapshot. The mini-agent receives the locally sealed selection and keeps the disposable sandbox.

## Acceptance

From the repository root, use a fresh output directory outside the checkout and a working IntentLock user sandbox. Add `--live-codex` to test with the signed-in Codex CLI.

```sh
python3 provenance/intake-check.py /tmp/intentlock-intake-check --live-codex
go test -race ./...
go -C provenance test -race ./...
```

The protocol check verifies that restricted content stays out of the reply, scanner-pin mismatch fails closed, identical tool output reuses its version, changed bytes are refused, and archives import only under the correct digest and valid framing. The S3 tests use a mock HTTP endpoint and exercise exact owner and version selection, Compliance mode, retention horizon and byte integrity.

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

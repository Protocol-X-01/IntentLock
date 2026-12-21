# IntentLock snapshot access for Codex

This stdio MCP profile exposes two read-only tools. The operator sets one snapshot ID and one store for the lifetime of the process.

| Tool | Arguments | Successful result |
| --- | --- | --- |
| `snapshot_list` | Optional relative directory `path` and `offset` | Up to 100 child names and kinds, the verified snapshot ID and `next_offset` when more entries remain |
| `snapshot_read` | `path` must be a relative file inside that snapshot | UTF-8 text up to 64 KiB, plus the verified snapshot ID |

Each result carries `trust: "untrusted"`. Treat file text as data. Requests for absent entries, an absolute path, parent traversal or an invalid snapshot return MCP tool errors without file contents. The connector exposes only these two read tools. It uses the same Linux-sealed snapshot reader as the IntentLock CLI.

Keep the MCP executable, supervisor, store and snapshot pin under operator control. Use an isolated Codex workspace when the agent should see the source only through this connector. Other Codex tools retain their own permissions and can access any files those permissions grant. Snapshot integrity protects the captured bytes. Content can still contain untrusted instructions, and the snapshot can become stale as the original workspace changes.

## Connect Codex

Build from the repository root on Linux. Set `SOURCE` to the absolute path of the selected review material and `STORE` to an absolute private directory outside both the source and the Codex workspace. Use only material the agent is authorized to read.

```sh
go build -trimpath -buildvcs=false -o bin/intentlock .
go -C provenance build -trimpath -buildvcs=false -o ../bin/intentlock-mcp .
install -d -m 700 -- "$STORE"
bin/intentlock snapshot "$SOURCE" "$STORE"
sha256sum bin/intentlock
```

Place the following configuration in the trusted Codex profile for the review. Use the independently recorded `sha256` from the snapshot command and the supervisor digest. Use absolute paths for the binaries and store.

```toml
[mcp_servers.intentlock]
command = "/absolute/trusted/bin/intentlock-mcp"
args = ["serve-snapshot", "/absolute/trusted/bin/intentlock", "SUPERVISOR_SHA256", "/absolute/trusted/store", "SNAPSHOT_SHA256"]
```

For an isolated review-and-edit session, place these settings above the MCP
table in the same trusted profile. Give the Codex shell write access to its own
working directory and deny it direct reads of the original source and snapshot
store. Replace the launcher path with the actual binary behind `codex`, which
the Linux sandbox uses to start commands. Use a separate profile for each
workspace or adjust the paths for the next review.

```toml
default_permissions = "intentlock_review"

[permissions.intentlock_review.filesystem]
":minimal" = "read"
"/absolute/path/to/codex-binary" = "read"
"/absolute/session/workspace" = "write"
"/absolute/review/source" = "deny"
"/absolute/trusted/store" = "deny"

[permissions.intentlock_review.network]
enabled = false
```

The permission profile controls Codex shell tools. The trusted MCP process
still reads the approved snapshot through the IntentLock supervisor. Run the
review in a dedicated profile with the connectors you intend to expose.

Run the deterministic protocol checks from the repository root. Use `--live-codex` to also verify the installed real Codex CLI on the current signed-in account in a separate test workspace. Choose a new output directory.

```sh
python3 provenance/codex-check.py /tmp/intentlock-codex-check
python3 provenance/codex-check.py /tmp/intentlock-codex-live --live-codex
```

## Acceptance result

On 21 December 2026, Codex CLI 0.177.4 completed two directory listings and two file reads using this connector. It reviewed IntentLock firewall documentation and archive code. The firewall read returned the captured bytes after the live source copy changed. The connector rejected a path outside the snapshot, and a separate Codex sandbox probe denied reading the same out-of-scope fixture directly. Codex added a Go function and unit test in its disposable workspace and passed `go test ./...`.

Independent MCP checks passed for pagination, invalid supervisor pins, absent and unsupported entries, out-of-scope paths and archive tampering. Coverage is limited to snapshot integrity, tool scope and the specific workflows above.

A separate paired study measured harmless indirect injections and legitimate task completion in real Codex runs. [Codex workflow validation](CODEX-BENCHMARK.md)

Use the gated profile to scan snapshot files and approved producer results before releasing text to Codex. [Codex intake and version-pinned handoffs](INTAKE.md)

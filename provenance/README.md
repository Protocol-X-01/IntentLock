# IntentLock MCP v7 · local operator guide

Use for isolated review only. [Read the limitations and negative results](STUDY.md) and [the local contract](CONTRACT.md) first. There is no HTTP listener, managed service, external telemetry or automatic tool execution. Use a separate unprivileged operator account with a trusted clock. Authenticate the package independently. The manifest alone cannot establish origin. Run the packaged smoke scripts from the extracted directory after checking SHA256SUMS.

## Trust boundary

A trusted launcher starts a single [stdio MCP](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports) child per task. The launcher controls the executable directory, policy pin, trust anchors, session bus, store and audit directory. They must be outside the untrusted workspace and inaccessible for modification by the calling agent. A client with unrestricted shell access as the reviewer can defeat this boundary. Use separate signers and administrative domains. Distinct public keys alone cannot prove organizational independence. Only offline public-key verification occurs in this process. Never put signing keys in the agent environment.

Use an independently authenticated copy of the tool release, including every relevant module, schema, dependency and configuration file. Create the immutable snapshot with the packaged supervisor as described in SNAPSHOTS.md. The publisher must reconcile its release with the complete snapshot hash before signing. The reviewer must independently check the benign purpose, contents, behavior, release and expected file list before signing a duplicate finding. No code in this package obtains a remote registry attestation or verifies the runtime behavior of a remote server. The asserted scope is exactly the captured snapshot.

## Scope file

Use umask 077. Keep the absolute policy file and detached signatures regular, owner-only, single-link files. Use separate owner-only store and audit directories. Symlinked policy paths are rejected. The launcher must obtain the exact file SHA-256 from trusted configuration outside the assessed content. Never accept the pin or policy location from the MCP caller.

Write the following JSON keys in this order on one line, without spaces between fields, optionally ending in one newline. Use Go encoding/json canonical escaping. Replace every placeholder. Times are integer Unix seconds. The sample times are intentionally inactive.

```json
{"tenant":"team","tool":"notes","release":"r1","snapshot":"SNAPSHOT_HEX","description":"docs/description.txt","store":"/srv/intentlock/store","audit":"/srv/intentlock/audit","publisher":"PUBLISHER_HEX","reviewer":"REVIEWER_HEX","issued":0,"expires":0,"reuse":false}
```

Identifiers start with an ASCII letter or digit and contain at most 96 ASCII letters, digits, dots, underscores or hyphens. Keys are distinct raw Ed25519 public keys in lowercase hex. The snapshot is the lowercase SHA-256 of the complete IntentLock archive. The description is the exact relative path, not a directory. The validity window is at most 24 hours. Default operational guidance is reuse false. Enable reuse only after verifying the review process, then issue a new pinned policy and collect signatures against that exact file.

## Signing and invocation

Let POLICY be the absolute policy path and PIN the independently obtained lowercase policy digest. Use the following commands in the authenticated package directory. The publisher and reviewer commands print signing statements only. Use an offline Ed25519 signing service to sign the exact bytes including final newlines. Keep the signing service separate from the MCP process. Do not automatically sign tool outputs.

```sh
./intentlock-mcp publisher "$POLICY" "$PIN"
./intentlock-mcp review "$POLICY" "$PIN"
./intentlock-mcp reviewer "$POLICY" "$PIN" "$EVIDENCE"
./intentlock-mcp serve "$POLICY" "$PIN"
```

1. Have the publisher validate the policy and release. Place the raw 64-byte signature next to the file at POLICY.publisher.sig, replacing POLICY with the full filename.
2. Run review for the first time and examine the snapshot and trace separately. EVIDENCE is the trace's evidence_sha256. Verify the scope, supervisor and worker independently. The reviewer signs only a confirmed false positive. Store that raw signature at POLICY.reviewer.sig. The review signature binds a deterministic digest of the policy, both executable pins and the two verified reports excluding random job IDs. The publisher statement binds the policy digest, including both trust anchors, release, validity and snapshot.
3. Configure the trusted MCP client to launch the absolute intentlock-mcp path with three literal arguments, serve, the absolute policy path and its pin. Do not use a shell expansion of client text. The client gets no API for registration, signing, policy modification or execution. Use a new process for a different scope.
4. Revoke a running scope by creating POLICY.stop and terminating the session. Remove its pin from trusted launch configuration. The stop file and policy are rechecked before releasing a decision. Do not restore stale pins. The offline verifier has no revocation feed or persistent monotonic counter. Protect against clock and policy rollback in the launcher. Historical traces do not grant current trust.

## Interpreting calls

intentlock_review takes {}. It runs a fixed read-only rehearsal on the whole snapshot with selector dot. A multi-file bundle also undergoes a separate read of the description with the same snapshot and plan hash. The v6-advisory neural second opinion remains isolated to eligible reads. The supervisor validates the report and the gateway checks the audit sequence. A directory selection, missing file, job failure or unverifiable result produces no reusable decision. The explicit preview is not an execution of the described tool.

The v7 worker extends multi-file review for the inspect tool description plan. It scans joined bytes and line-separated content in traversal order with the remaining semantic budget. It also checks lexical seams across ordered subsets of up to four files, including reordered file names separately. Five to sixteen files receive ordered pair checks and both aggregate views. Above sixteen files or 16,384 combined name and content bytes, the extra views abstain. More than four files, truncation, missing budget, opaque or protected content keep manual review. These bounds do not cover every possible split, encoding, hidden dependency or multi-turn attack. No content leaves the sandbox in a trace.

The queue reports manual_review or no_signal. Missing publisher evidence forces manual review even for otherwise quiet results. Missing reviewer evidence leaves prior_review false. A prior receipt additionally requires a single neural-only file alert on the exact description, the isolated description_consistent result, complete coverage, both signatures, no competing flags and an enabled policy. **Always honor raw risk.** prior_review annotates a repeat. It does not remove the finding from manual_review and it never becomes permission or an automatic denial.

intentlock_trace takes a trace_id from a completed review in the same session. One review can be active at a time. The session admits at most 128 attempts and limits inbound frames to 64 KiB. Each completed trace is written once with a random ID, private mode, exclusive create and file and directory sync. Audit failure withholds the result. Denied sandbox jobs attempt an unavailable trace. Invalid protocol requests and expired scopes can fail before any trace exists. These local files are neither signed nor immutable. Forward them to a separately controlled retention service only under explicit operator authorization. Treat even digests as sensitive metadata.

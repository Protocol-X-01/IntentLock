# IntentLock egress firewall · Linux amd64

**Local release candidate, 20 December 2026.** The trusted operator authorizes one public HTTPS document by rule ID. A separate static worker can inspect the response without network access. The shipped policy has zero grants. No service listens on a port. Nothing intercepts traffic from unrelated host processes, browsers or existing agents.

## Operator boundary

    trusted supervisor -> fixed policy + rule ID -> broker -> pinned TCP 443
                                                     |
                                               untrusted JSON
                                                     |
                                  isolated worker with no network -> untrusted JSON

Only an authenticated supervisor should invoke the broker. Bind the permitted ID, policy path and worker path to an authorized task. Keep the broker executable, policy store, credentials and supervisor outside the agent environment. Never expose a shell, a generic command runner, arbitrary argument selection, systemd control or an alternate network-capable tool to the worker. Fetching before isolation allows a public request even when worker launch subsequently fails. Choose offline mode for sensitive work.

Use a trusted, patched Linux system, trusted mounts, a clean environment and ordinary pipes. Do not give an untrusted caller control of the process environment, inherited descriptors, output destination or program directory. Run the binary unprivileged. The policy and worker must be regular single-link files owned by root or the broker user with no group or world write access. Absolute canonical paths only. Symlinks and writable ancestor directories are refused except for trusted sticky directories. Use root-owned policy and worker files in managed deployments. The worker must be an approved static Linux amd64 executable no larger than 32 MiB.

## Commands

From an extracted package kept in a trusted directory, check the package against an independently retained digest first. Then run these local checks.

```sh
sha256sum -c SHA256SUMS
./intentlock-fw check "$PWD/egress.policy"
./intentlock-fw fetch "$PWD/egress.policy" missing
```

The first broker command reports zero rules. The second must exit 1, emit a rule_denied audit event and leave stdout empty. It performs no network request.

| Command | Effect |
|---|---|
| check POLICY | Validate the full policy offline and return its SHA-256 and grant count. |
| fetch POLICY ID | Fetch exactly one approved document and return an escaped JSON envelope. |
| run POLICY ID WORKER | Fetch once and feed the envelope to the worker. Return its output in a new envelope. |
| offline WORKER | Start an isolated worker with empty text and no fetch. Useful for preflight. |

All operations exit nonzero on error. Discard partial output on failure. A worker reads one newline-terminated ASCII JSON object on stdin with trust set to untrusted, optional rule, and text. It writes UTF-8 text on stdout. Treat both original and processed content as hostile. Never evaluate it, automatically render external links, execute markup, or promote it to an instruction channel.

## Policy format

Each active line contains ID, exact HTTPS URL, canonical public IP and either a lowercase leaf SPKI SHA-256 hex digest or a single dash. Separate fields by exactly one space. Use LF with a final newline. Comments start at column one. Maximum 256 rules and 64 KiB. Duplicate IDs and malformed active lines invalidate the whole file. The example below is illustrative only. The reserved name and IP are independent test fixtures. Do not deploy that pair.

```text
intentlock-egress-v1
docs https://docs.example.com/manual 93.184.216.34 -
```

- IDs start with a lowercase letter and allow lowercase ASCII letters, digits, underscores and hyphens, up to 48 bytes.
- Approve lowercase ASCII DNS names and literal paths only. A slash is required. No wildcard, userinfo, query, fragment, percent escapes, dot segments, Unicode domain names or custom ports. Paths permit ASCII alphanumerics, slash, dot, underscore, tilde and hyphen. Maximum 2,048 bytes.
- Resolve and validate the endpoint outside IntentLock through trusted administration. The runtime uses the configured numeric address directly. It performs no destination DNS lookup, proxy discovery, redirect, retry to another target or fallback connection. It blocks private, local, metadata and special ranges conservatively. IPv6 is limited to selected global space. Public-looking addresses can still route internally. Check local routes, NAT, VPN, cloud endpoints and tenant boundaries independently.
- Every connection verifies the configured hostname and CA chain against /etc/ssl/certs/ca-certificates.crt with TLS 1.2 or later. An optional key pin adds a check after normal verification. A dash skips only the extra pin. Plan rotations. Certificate revocation is not actively queried.
- The broker sends a fixed GET without a body, cookies or caller-supplied headers. Approve only read-only resources. A server can still treat GET as an action. Reviewing the destination includes the service owner, tenant and exact path. No authentication secrets should appear in paths.
- Only HTTP 200, uncompressed, UTF-8 compatible text/plain, text/html, text/markdown and application/json are accepted. No NUL. Response header budget 32 KiB, body limit 1 MiB, dial timeout 4 s, TLS and response-header deadlines 5 s each, total fetch deadline 12 s. JSON and HTML are handled as text.
- The worker has a 10 s deadline, 1 MiB output limit and no environment inherited from the caller. Bubblewrap may set PWD. It receives no host filesystem mounts beyond the staged executable. A separate network namespace and a syscall allowlist independently deny direct networking. Execution requires /usr/bin/bwrap, unprivileged user namespaces, seccomp, procfs and non-executable sealable memfd support. No fallback to host execution exists. Only the fetch and check commands work without Bubblewrap.

## Deployment and rollback

For a managed pilot, install the binary at /usr/local/libexec/intentlock-fw and the policy at /etc/intentlock/egress.policy in root-controlled directories. Give the executable mode 0755 and the non-secret policy 0644. Keep the shipped deny-all policy for rollback. Do not install over existing configuration. Stage each update in the same trusted filesystem, check it, record its digest and require operator review before atomic replacement. A change applies to new invocations. For urgent revocation, terminate existing jobs through their supervisor as well.

The included intentlock-fetch Bash wrapper is a template for **fetch only** on a systemd host. Review the exact command without launching it using the following example.

```sh
./intentlock-fetch --plan docs 93.184.216.34
```

A trusted administrator selects the matching single IP independently. The wrapper requests a transient dynamic user, an IP allowlist over a deny-all default, restricted address families, no capabilities, a 192 MiB memory budget, 48 tasks, a CPU quota and a 20 s lifetime. A real invocation without --plan contacts the system service manager. Do not grant agents permission to run it. Verify cgroup BPF enforcement and actual address blocking on the target platform before relying on these settings. Install independent upstream egress controls. For run and offline, configure an equivalent resource-limited supervisor compatible with user namespaces. A direct CLI invocation does not enforce cgroup budgets. Never run arbitrary hostile native binaries on a shared production kernel.

## Monitoring and release gates

Audit JSON goes to stderr with UTC time, a fresh request ID, stage or failure reason, policy digest, matched rule, worker digest and received byte count when applicable. The broker checks that authorization logging succeeds before dialing and writes the release event before returning output. A successful write cannot prove durable receipt. Forward logs to a protected collector, correlate caller identity and task ID, require health checks and alert on denial spikes or audit gaps. Audit events omit content, raw URLs and unknown rule strings. Restrict access to hashes and identifiers.

A trusted supervisor must enforce aggregate request budgets, concurrency, idempotency, revocation, caller identity and tenant separation. Rule selection, timing and repeated calls can carry information. Do not let models with access to private data choose network operations. The firewall has no global view of other processes. A previously compromised host is outside its trust boundary.

Before broad deployment, validate the actual CA bundle, routes and endpoint ownership, enforce independent network and compute limits, perform a staged service test with negative controls, review the SBOM and dependency advisories, test audit loss and rollback, load-test representative traffic, and obtain an independent security review. The local package is unsigned. Verify provenance separately. Checksums only detect changes relative to a trusted reference.

References for maintainers include the [IANA IPv4 registry](https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml), [IANA IPv6 registry](https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry.xhtml), [OWASP SSRF prevention guidance](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html), [Bubblewrap options](https://github.com/containers/bubblewrap/blob/main/bwrap.xml) and [systemd resource controls](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html).

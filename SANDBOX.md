# IntentLock disposable sandbox v1

Run an approved static analyzer once on a verified snapshot selection. The supplied Go inspector returns file names, byte counts, SHA-256 values and review flags for common instruction and startup files. It does no inference or script interpretation. A missing flag says nothing about file safety.

## Host and trust boundary

The validated profile is unprivileged Linux x86-64 with a systemd user session, unified cgroup v2 with memory, swap, PID and CPU controllers, unprivileged user namespaces, seccomp, openat2, statx mount IDs and non-executable sealed memfd support. The host supplies /usr/bin/systemd-run and /usr/bin/bwrap. The local reference used Linux 7.2.15, systemd 262 and Bubblewrap 0.13.1. The Linux ARM64 build needs native acceptance. No fallback runs the analyzer on the host.

Use an isolated service account, a trusted launch environment, root-managed immutable executables and a local private store outside the workspace. Protect the runner, analyzer allowlist, expected snapshot digest, package checksums and audit destination independently. Only the supervisor may choose the analyzer, its pin and the allowed selection. Never derive those approvals from an untrusted project or a model. A digest alone gives no provenance. Arguments including the selector can be visible in process metadata.

The kernel, system manager, host administrators, same-account processes, Bubblewrap, supervisor and approved analyzer supply chain are trusted. Snapshot bytes and every result are hostile data. Kernel compromise, side channels, forensic erasure and safe execution of arbitrary malware are outside this profile. Use a separately isolated VM for workloads requiring a distinct kernel. No live mounts from the source tree, host tools, credentials, network grants, instruction vault or evaluation agent are provided to the worker.

## Acceptance and operation

Authenticate the release through a separate trusted channel before extraction. In the extracted directory run the following as a regular user on a local filesystem that supports private snapshot creation. The smoke test creates and removes its own synthetic fixture.

```sh
sha256sum -c SHA256SUMS
./sandbox-smoke.sh
```

For production configure STORE as an absolute path owned by the account with mode 0700. Supply the trusted SNAPSHOT_SHA256 and INSPECTOR_SHA256 separately. See [snapshot operations](SNAPSHOTS.md) for the archive format. From a verified package directory use a private, fresh result directory for each call.

```sh
umask 077
job=$(mktemp -d)
if ./intentlock sandbox "$STORE" "$SNAPSHOT_SHA256" "$PWD/intentlock-inspect" "$INSPECTOR_SHA256" . \
    >"$job/result.json" 2>"$job/audit.log"
then
    printf 'Review untrusted result in %s\n' "$job"
else
    printf 'Discard output and review audit in %s\n' "$job" >&2
    exit 1
fi
```

Replace the final dot with an exact relative file or directory. Original relative paths are preserved. Ancestors can appear as empty scaffolding. The whole snapshot is verified even when one file is selected. Nothing is automatically granted access to a newer snapshot. The supervisor reads and validates a pinned, single-link, owner or root controlled static native ELF up to 32 MiB. Builds with an interpreter, dynamic segment, special mode bits or group or other write permission are rejected. Use a regular non-PIE static Go build. A custom analyzer must meet the same trust and compatibility requirements.

## Enforcement

* The default command re-executes inside a transient scope with a 30 second outer runtime limit. The supervisor checks the actual leaf cgroup and requires itself as the sole process before launch and after teardown. Limits are 384 MiB memory, zero swap, one CPU equivalent and 64 tasks per job. Enforce an aggregate job limit at admission. Set a deployment-level deadline and clean up a stuck scope independently.
* For a different orchestrator use the same arguments with sandbox-scoped only in an already dedicated, bounded cgroup with standard host procfs and cgroupfs. The orchestrator must enforce the outer deadline, kill the entire group on supervisor loss and remove the group. The runner checks resource files and membership but cannot attest the external watchdog.
* The supervisor seals input and transfer descriptors. Up to 512 selected records, 256 files, 16 MiB of contents, 4000 bytes per path and 1 MiB of setup arguments are accepted subject to snapshot and host limits. Input is copied as mode 0400 files to a 24 MiB tmpfs remounted read-only. Workspace executable bits are discarded. The root is read-only. The only writable directory is a fresh 8 MiB /tmp.
* Bubblewrap creates private user, PID, mount, network, UTS, IPC and cgroup namespaces. The worker is PID 1 with no capabilities, no nested user namespaces, no host procfs and a minimal environment. The default-deny syscall filter permits Go threads, file operations and scratch writes. It denies sockets, process forks, mount changes and executable mmap or mprotect requests. Initial execve is required and can re-enter the approved binary. The filter relies on the mount layout and descriptor isolation.
* The supervisor limits core dumps to zero, descriptors to 512 and regular file size to 32 MiB. The worker gets eight seconds including Bubblewrap setup. Excess output, cancellation or failure discards the result. Parent death signals, PID namespace teardown and descriptor closure dispose of job resources. The runner waits up to one second for the cgroup check after the child exits. No promise of secure memory wiping is made.

## Results and audit

Accept only a zero exit code and a complete single JSON result whose job, digests and selection hash agree with the request and audit. The selection digest covers the literal UTF-8 selector. The untrusted text field contains up to 1 MiB of UTF-8 without NUL before JSON encoding. It can contain deceptive instructions or control characters after decoding. Use a safe viewer, never a shell, template or privileged prompt. The inspector encodes a JSON array inside that string. Worker stderr is discarded. Never use a shared terminal for sensitive results.

Capture stderr separately. Structured events include requested, verified_launch when preparation succeeds, then cleaned_release or denied. The release event authorizes writing stdout and does not attest delivery. Diagnostics may also appear as plain text. Invalid CLI input, early startup failures or abrupt termination may have incomplete audit trails. Reject missing events, partial output or failed jobs. Forward events to protected storage with independent retention and alert on missing completion. The local event stream has no built-in WORM guarantee. A failed audit write prevents normal release. On a cleanup alert quarantine the worker node, terminate the job scope and confirm it is empty before reuse.

## Validation from source

Run make test, make sandbox-test, make sandbox-race and make sandbox-trace on a trusted native test host. Set STRACE to an absolute path if necessary. Live tests use real user scopes and synthetic input. make sandbox-package builds both Linux archives with Go metadata, CycloneDX files and checksums and smoke tests the native package. Repeat live tests on each host profile before rollout. Validate service-level concurrency, memory pressure, abrupt host failure, audit retention and independent security review before production.

Host references include the [Bubblewrap options](https://github.com/containers/bubblewrap/blob/main/bwrap.xml), [kernel cgroup v2 interface](https://docs.kernel.org/admin-guide/cgroup-v2.html) and [seccomp interface](https://man7.org/linux/man-pages/man2/seccomp.2.html).

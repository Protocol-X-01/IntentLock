# IL-G16 · isolated TPM witnesses

Linux amd64 candidate for fresh advisory workflows. Read G15.md for the global recovery procedure and G14.md for regional operations. Use intentlock-hardware, /il16/, history-hardware-, IL16_ and IntentLock/G16/ throughout. Install the pinned etcdctl beside the broker as in G12.md. Keep the primary, spare and two regional etcd clusters. Replace all four global witness clusters with isolated signing services. G14 regional signatures remain separate.

## Trust and provisioning

Use four independently administered witness hosts. Keep the broker, custodians, primary and standby operators outside the witness service accounts. Each witness requires a private directory, isolated TPM, dedicated non-root identity and read-only installed binaries. The launcher must fix the service role, directory, binary and hardware mode. Never accept these arguments from the remote caller.

Provision through an independent TPM administrator. The shipped service neither provisions nor clears hardware. Check handles for collisions before provisioning and never evict an existing key to make room. Each host uses its own resources.

| Item | Required configuration |
| --- | --- |
| Device | /dev/tpmrm0, narrowly scoped to the service |
| Persistent key | 0x81010070, TPM-created ECC NIST P-256, ECDSA SHA-256, SHA-256 name, fixedTPM, fixedParent, sensitiveDataOrigin, userWithAuth, sign, noDA, unrestricted signing |
| NV index | 0x01500070, SHA-256 name, 32 bytes, extend type, authRead, authWrite, noDA, empty policy, initially unwritten |
| auth | Owner-only binary file in the service directory. Two distinct random 32-byte authorization values, signing key first and NV second. Deliver from protected credential storage. Never pass secrets on the command line |
| policy | Identical canonical Council bytes under the same directory after enrolment review |

Check the endorsement and attestation chain, certify the signing key with a fresh challenge and compare its attributes and public point against independently verified hardware inventory. Verify NV provisioning separately. The broker pins an administrator-approved public key. It has no automatic manufacturer certificate validation. See [TPM key certification](https://tpm2-tools.readthedocs.io/en/latest/man/tpm2_certify.1/) and [NV extend semantics](https://tpm2-tools.readthedocs.io/en/latest/man/tpm2_nvextend.1/). Isolate hierarchy credentials that could clear the TPM or redefine an index. A software simulator is for laboratory use only.

Invoke a fixed command on the signer host, once per request. For example, a launcher restricted to the broker role can run

```sh
exec /opt/intentlock/isolated.sh /opt/intentlock/intentlock-hardware /srv/witness hardware broker
```

Use separate forced commands over authenticated transport with pinned host keys, no shell access, forwarding or user-controlled environment. The launcher needs Bubblewrap with user namespaces enabled. It clears the environment, drops capabilities and exposes the binary, private state and TPM to the isolated process. Use separate credentials per role. Keep the signer host and device bus trusted. TPM authorization uses password sessions.

Run identity-key locally to obtain the 33-byte compressed public point as lowercase hex. Append Hardware to the G15 Council after Custodians, with the four verified public points in slot order. Mirrors now describe logical slots. For zero-based slot i, Cluster is i+1, CA is the SHA-256 of the initial lowercase point text without newline, and Endpoints is an empty array. The fields remain fixed after rotation. Use the Council digest for profile Root, IL16_PIN and the primary and spare policy guards. Set IL16_POLICY to the canonical Council file and IL16_ROSTER to an owner-only file initially containing exactly [].

Distribute the Council to the four initial hosts and run init once per host. It commits the genesis record to the NV index. Refuse a host with unexpected prior state. A lost record requires replacement. Never reset the index or reuse the key. Retain every content-addressed record with independent immutable backups.

Set IL16_MIRRORS on the broker to a protected absolute directory of executables named 0 through 3. Each connects stdin and stdout to the corresponding forced command with no arguments or banners. The five-second client deadline covers transport and TPM processing. Give each caller its own directory. Use broker for receipt writes, identity and consent for their own stops, transfer for regional markers, observer for read checks and seal for global recovery. Keep init, inspect, identity-key, candidate, lock, join and commit restricted to local maintenance. Preserve authenticated role separation. The included isolated.sh takes its arguments from the trusted deployment, never from a request.

## Replacement and rotation

Use a fresh key and fresh NV index on an independently verified host for each change. Rotate one slot at a time. Keep three healthy retained witnesses. Suspend submissions and review delivery. Queue outstanding withdrawals for reconciliation. A partial lock can stop service. Do not unlock a minority manually.

All service input is compact canonical Go JSON without a trailing newline. Key and digest strings are lowercase hex. Byte arrays use standard base64. All approvals and signatures cover the declared field order. The source fixture witness/check.py demonstrates the sequence with ephemeral lab credentials.

1. Run inspect on the three retained hosts through trusted maintenance channels. Require identical maps. Data includes policy, seal and activation metadata and all application records, excluding the per-slot cluster guard. Its SHA-256 over compact JSON with sorted keys is State. Verify against independent withdrawal and receipt evidence.
2. Construct Migration with History (current roster array), Next (transition) and Data in order. Next fields are Plan, Candidate, Approvals, Locks, Join. Start byte fields as null and lists as empty arrays. Plan fields are Root, Parent, State, Key, Index, Issued, Expires. Root is the Council digest. Parent starts at Root and subsequently equals the previous Plan digest with both timestamps zeroed. Key is the replacement public point. Index is the outgoing zero-based slot. Use Unix seconds and a maximum 600-second window.
3. On the empty candidate run candidate with Migration on stdin. Put its returned signature in Candidate. Obtain two or three distinct custodian signatures over ASCII IntentLock/G16/replace/v1, LF, then canonical Plan bytes. Each Approvals element has Key then Signature. Custodians must independently verify the candidate's hardware identity and the state before signing.
4. Run lock with Migration on each retained host. Collect all three signed vote objects into Locks. Each host verifies the candidate signature, approvals and its exact local state before committing its lock. Retry the same plan if interrupted. If a window closes before all three locks, renew only the timestamps, obtain new candidate proof and approvals and recollect the three locks. A locked host accepts no different transfer. Archive the complete bundle before continuing.
5. Run join on the candidate and put its returned signature in Join. The candidate checks all three locks and commits the complete image before signing. Verify its inspect result. Archive the completed bundle securely. After locking, identical join and commit retries are allowed beyond the initial window.
6. Run commit with the complete bundle at all three retained services. Replace the one transport mapping across all roles. Append Next to the roster file through atomic publication. Leave all earlier entries intact. Check every current receipt and withdrawal, replay pending withdrawals and acquire fresh leases before returning to review. Quarantine the retired host. The old roster cannot collect three current responses.

The service supports 64 transitions per Council. Monitor disk growth, NV endurance and the bounded image size. Stop well before limits. Read STUDY.md before considering operational acceptance.

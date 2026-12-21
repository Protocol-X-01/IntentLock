# IL-G12 · distributed workflow review

Linux amd64 study broker. Use G11.md in the archive for the user approval, ticket, plan, lease and sandbox formats. Keep the existing private-file, trusted launcher, receipt, clock and immutable vault requirements. Replace the executable with intentlock-fleet, every broker domain with IntentLock/G12/ and the vault namespace with history-fleet-. Create a new unique tenant and stream pair per workflow. Never reuse a stream or move a live profile between clusters. Leave earlier vaults unchanged.

All results remain advisory with mandatory human review. Run ingest and recheck with a dedicated pipe as in G11. Withhold on missing or malformed output, nonzero exit, stale receipt or unavailable quorum. Never queue an execution from this broker.

## Operator provisioning

1. Provision three or five voting members of a dedicated etcd cluster in separate failure domains. Use separate client and peer trust roots, authenticated TLS on both planes, a dedicated cluster CA, restricted network access, client certificate authentication, enabled RBAC, encrypted storage and monitored backups. Before serving requests, initialize /il12/cluster exactly once with the cluster ID in decimal ASCII without whitespace. Confirm key version 1. Only the platform administrator may provision this guard. Require independent out-of-band verification of the ID, CA hash and endpoint list.
2. Verify the archive checksums. The external etcdctl dependency must be installed beside the broker. Run bash fetch.sh from the extracted directory or provision the exact pinned CLI offline. The helper fetches the [v3.7.5 release](https://github.com/etcd-io/etcd/releases/tag/v3.7.5) and checks both archive and binary hashes. No server, TLS credentials, test issuer or sample policies are included. Protect binaries, profile pins and mounts against modification.
3. On each host set INTENTLOCK_FLEET_DIR through the trusted launcher to an absolute owner-only directory holding private regular files ca.pem, cert.pem and key.pem. The broker checks the exact CA file hash. Set INTENTLOCK_FLEET_ENDPOINT only to constrain a client to one of the pinned URLs. Otherwise the broker passes all endpoints to the CLI. Never forward agent environment variables. Each broker and administrator needs its own certificate. The service process must have no access to authority keys.
4. Prepend Fleet to the G11 profile using the field order below. Use an unsigned JSON integer for Cluster, lowercase SHA-256 for CA and distinct lowercase Ed25519 public keys for Identity and Consent. Use explicit HTTPS ports. Give every broker the identical pinned profile bytes and consistent absolute mount paths. Store trusted role-to-principal and tenant enrollment mappings separately from agent inputs.

```json
{"Cluster":123,"CA":"CA_FILE_HASH","Identity":"IDENTITY_KEY","Consent":"CONSENT_KEY","Endpoints":["https://a.example:2379","https://b.example:2379","https://c.example:2379"]}
```

### Authority boundaries

Use separate administrative teams, key stores, access policies and audit trails. In addition to G11's seven roles the following signatures are required. Use canonical Go JSON, Unix seconds, at most 24 hours of validity, detached raw .sig files and the G11 signature convention with the G12 prefix. Deliver verified files to Route.Status at each site using a trusted channel. The signed user approval is still required on every event.

- The identity administrator independently authenticates the principal and enrolls the exact user key. Sign PIN.identity under domain identity.
- The consent administrator verifies that enrollment, the user's signature on the exact ordered workflow, informed consent and current withdrawal status. Sign PIN.confirmation under domain confirmation. Identity and Approval are digests of the exact respective JSON files. Confirmation cannot predate enrollment.

```json
{"Tenant":"TENANT","Principal":"ID","User":"USER_KEY","Issued":0,"Expires":0}
{"Identity":"ENROLLMENT_HASH","Profile":"PIN","Approval":"APPROVAL_HASH","Issued":0,"Expires":0}
```

Grant every role read access to the exact /il12/cluster guard. Scope other permissions to the smallest applicable keys. H is lowercase SHA-256 of compact Go JSON.

| Role | Additional permissions |
|---|---|
| Broker | Read and write /il12/slot/H([Tenant,Stream])/ prefix. Read the two withdrawal keys below. |
| Identity administrator | Read and write /il12/identity/H([Tenant,Principal,User]) |
| Consent administrator | Read and write /il12/consent/PIN |

Grant no access between the two administrative namespaces. Keep raw etcd credentials inside isolated trusted launchers. The broker commands create withdrawal markers without replacement. Ordinary etcd write permissions also permit deletion. These keys are not WORM. Protect against privileged changes separately, monitor overwrites and deletion, and quarantine the cluster if tampering or rollback is suspected. Disallow restoring old state into service under the same trust configuration.

## Withdrawal and partitions

Use the respective administrator certificate and an independently verified profile pin.

```bash
./intentlock-fleet revoke-identity "$profile" "$pin"
./intentlock-fleet revoke "$profile" "$pin"
```

The first permanently suspends this tenant, principal and enrolled user key across profiles in the cluster. The second stops this profile. Neither clears an existing denial. Repeating a request verifies the original marker. To quarantine a host immediately use local-stop with the same arguments and cease lease renewal. A local stop does not propagate. Never treat a failed or timed-out distributed write as acknowledged. Persist the request in a separate protected incident log, stop lease issuance and retry until confirmed. A connected majority can still serve earlier state until withdrawal reaches quorum.

Use recheck with the current receipt immediately before displaying a pending review. The last successful quorum transaction orders the check relative to withdrawals. A withdrawal ordered later cannot retract output already in flight. Never rely on cached reviews. Require separate downstream authorization. No hard real-time bound is provided.

## Consistency and recovery

The broker checks signed enrollment, countersignature, current receipt and absent withdrawals before a trial and again after the vault commit. It checks the local G11 gate at release. A slot reservation serializes each stream index with the preceding receipt. The signed outbox is synced before reservation. A local vault commit and consensus reservation are separate writes. After interruption keep the outbox and use recover against the previous independently held receipt. Only an identical signed reservation can be resumed. Audit the resulting receipt against the current cluster head. Recovery carries no workflow permission. On losing a race, quarantine the conflicting outbox and reconcile from the winning vault. Never delete slots to regain availability.

All participating hosts need the same authoritative vault history and protected recovery material or an explicit, verified handoff. The coordinator stores receipt references and denial markers only. It does not replicate vault objects. Loss of a winning proposal can stall the stream. During loss of quorum halt workflow progress. After restoration verify cluster identity, receipt continuity and pending withdrawals before resuming.

## Reproduction

From the repository root run bash fleet/verify.sh then bash fleet/package.sh. Retain frozen G11 build inputs. Requirements include Go, Python with cryptography and PyYAML, OpenSSL, the existing Linux sandbox, loopback TCP, and Syft for packaging. The integration lab uses disposable keys, a fresh local cluster, a pinned external OpenFGA model and TCP relays. Do not use production credentials or endpoints in the lab.

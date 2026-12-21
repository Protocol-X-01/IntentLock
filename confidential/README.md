# IL-G18 · confidential witness execution

Linux amd64 engineering candidate for AMD SEV-SNP guests with independently protected TPM services. Fresh deployments only. The broker is outside the hostile host. Each witness runs inside its own measured confidential guest. The parent OS, hypervisor, transport relay and backing store are untrusted. The measured guest kernel, approved image, guest credential provisioning, device boundary, broker, custodians and hardware trust anchors remain trusted.

This archive contains the broker, guest program and isolation launcher. It does not provide a bootable guest image, key management service or hypervisor configuration. Use a separately built and independently measured immutable appliance. Do not run a production witness as a normal process on the parent OS. Never expose guest consoles, arbitrary command selection, agent forwarding or a host-controlled debug channel.

## Deployment gates

1. Apply G15.md through G17.md with fresh IL18_ variables, /il18/ keys, IntentLock/G18/ domains and history-confidential- vault names. Use intentlock-confidential. Install the pinned external etcdctl at the broker only. Keep the broker, root policy, endpoints and signing authorities outside all witness hosts.
2. Launch a signed, measured AMD SEV-SNP image with VMPL 0, single socket, SMT off, no debug, migration agent, CXL or SEV-TIO, and alias checking complete. Pin the precise launch measurement and ID key digest. Require verified firmware, kernel, initrd, root filesystem, immutable entrypoint, restricted device access and no guest swap, crash dumps or interactive login. Ensure the launch chain authenticates all executable content and prevents untrusted command line or writable overlays. Verify that repeated isolated launches reproduce the G17 IMA profile. The [Linux SEV guest interface](https://docs.kernel.org/virt/coco/sev-guest.html) supplies the device report.
3. Use a protected in-guest TPM service or an independently isolated TPM with a protected command path, non-clonable state and rollback-resistant NV storage. A host-emulated TPM or unprotected host proxy is outside the accepted configuration. The software cannot establish this boundary by checking a device filename. Independently certify the pairing and protect the TPM hierarchy as in G17. This implementation requires both devices in the guest. Run `intentlock-confidential probe` inside the candidate. A positive diagnostic alone never authorizes a decision.
4. Provision an independent guest secret service that performs its own fresh hardware attestation before releasing anything. Bind release to the intended instance and measured image. Deliver auth, ak.auth, storage.key, policy and shield inside a private owner-only guest tmpfs. The first two use G17's formats. Generate storage.key as 32 fresh random bytes unique per witness and keep a protected disaster-recovery copy. Never publish these via host files, cloud-init, environment or command arguments. Revoke key release before retiring a guest. No automatic key release is implemented.
5. Configure a dedicated guest user. The measured service manager must fix all arguments and pass one duplex connection via stdin and stdout. Inside the confidential guest run

```sh
exec /opt/intentlock/guest.sh /opt/intentlock/intentlock-confidential /srv/ledger /run/witness-keys
```

The launcher needs Bubblewrap with user namespaces. It clears the environment, disables core dumps, drops capabilities and isolates the filesystem, processes and network. The guest requires a read-only tmpfs for /keys. Only the ledger mount is writable for persistence. Keep the writable volume disposable from a confidentiality perspective and durable from an availability perspective. Each full state image is encrypted using AES-256-GCM with a random nonce and witness-specific associated data. The TPM commits the ciphertext digest. Keep independent immutable backups. Limit writes to well under 2^32 per storage key and plan replacement well before the TPM endurance limit. Do not swap an existing key in place.

## Independent broker configuration

Use compact canonical Go JSON with no trailing whitespace. All file paths are absolute, private and protected from the untrusted host. Prepend Shield to the G17 Council. It is the lowercase SHA-256 digest of the separate shield file. IL18_PIN is the resulting Council digest. IL18_POLICY, IL18_SHIELD and IL18_ROSTER point to the corresponding files. The broker and guest must agree on policy bytes. The guest's protected policy and shield must be independently provisioned.

The shield file has ordered fields Guests and Roles. Supply one Guest per approved G17 platform, including spares. Fields in order are

| Field | Required value |
| --- | --- |
| Witness | G17 witness public point |
| Product | Milan, Genoa or Turin |
| Chip | Pinned 64-byte chip ID |
| Instance | Pinned 32-byte SNP REPORT_ID |
| Launch | Approved 48-byte launch measurement |
| IDKey | Approved 48-byte ID key digest |
| VCEK | SHA-256 of the trusted DER endorsement certificate |
| MinSVN | Positive guest security version |
| MinTCB | Unsigned packed AMD TCB version, compared component by component at launch and verification |
| MinBuild | Positive minimum firmware build |
| MinVersion | Minimum firmware API version, major in high byte and minor in low byte |

Encode byte fields as lowercase hex. Use unsigned JSON integers and preserve 64-bit precision. Require distinct chips, instances, VCEKs and witness keys. Collect these facts independently of the relay. Review current AMD security advisories when selecting floors. No generic minimum is safe for every deployment. Reboot or relaunch may invalidate the instance pin. Use a preapproved replacement or reviewed migration. Never update the baseline automatically.

IL18_ENDORSEMENTS is a private directory on the broker. Install the reviewed VCEK DER file named by its digest plus .der, and an independently refreshed AMD revocation list named by Product plus .crl in DER format. Keep the broker clock trusted. The verifier uses [go-sev-guest](https://github.com/google/go-sev-guest), embedded AMD roots, the local signed revocation list and the pinned VCEK. Missing, expired or future-dated revocation material blocks acceptance. No automatic network fetching.

Roles is a lexicographically ordered map from each of broker, candidate, commit, consent, identity, init, inspect, join, lock, observer, seal and transfer to a distinct lowercase hex Ed25519 public key. Use independent credentials, narrowly scoped to the protection domain. Never reuse custodian keys. The broker role handles live workflow slots. For each role set IL18_MIRRORS to an operator-controlled directory with a private caller.seed (32 bytes) and trusted executables 0 through 3. They must forward stdin and stdout byte-for-byte to the selected guest. A dedicated vsock relay is suitable. Host-side transport may be malicious. The executable running on the trusted broker must itself be protected. The guest authenticates the role from the signed request.

## Recovery and operations

Use normal G17 workflow commands for live decisions. For administration use `intentlock-confidential private SLOT WITNESS_POINT` with the appropriate role directory and G16 maintenance JSON on stdin. Use empty input for init and inspect. Slot selects the transport connector. The expected point independently selects the approved guest. Direct witness commands must never be exposed by the guest service manager. Obtain public points independently during device enrolment.

Follow the retained-witness procedure in G16 with all maintenance calls sent through private. The incoming guest needs its own attested secret release, independent hardware identity, certified TPM pair and preapproved shield entry. Archive signed approvals. After an ambiguous result reconcile exact state before retry. The G15 replacement procedure still requires three matching witness snapshots. Withhold reviews on loss of hardware evidence or quorum. See TRANSPORT.md and STUDY.md for protocol and acceptance boundaries.

# IL-G18 · confidential witness assurance

21 December 2026. Linux amd64 local engineering candidate. The broker remains advisory. The default application has not been changed.

## Evidence classes

* The test suite verifies the signature of a recorded AMD report and the supplied certificate against embedded Milan roots at a historical certificate-valid time. The report is a library fixture. It does not authorize a live session.
* The verifier tests generate signed synthetic SNP reports using isolated test keys. They exercise launch and ID key changes, different chip and guest instance, debug, migration, CXL, SMT, alias checking, VMPL, TCB, firmware, guest security version, stale challenges and changed signatures. Separate checks cover revocation and ciphertext integrity.
* The integration lab uses a separate executable with test-only endorsement roots and simulated devices. It runs Linux namespaces, TLS 1.3, six TPM simulators and twelve etcd members. It exercises replayed relay streams, key substitution, encrypted records, rollback, two replacements, global recovery, the returning primary and PCR drift. No production data or external services are used.
* The package script checks the extracted archive and passes the extracted release verifier a matching inspection request to the synthetic guest. The release must refuse it. A second check requires refusal of unprovisioned guest startup. Positive integrated drills still run with the separate laboratory executable. The release contains no lab signing provider or test roots.
* The development host exposes KVM and no SEV-SNP guest device. It cannot demonstrate hardware-enforced memory confidentiality. No physical confidential VM, isolated TPM, attested secret release or hostile hypervisor has been used for acceptance.

## Residual risks

The hostile host can observe traffic length and timing, withhold I/O, destroy backing data or cause denial of service. A session compromise inside an approved guest, a vulnerable measured kernel, malicious firmware, a broken hardware trust chain, side channels and a compromised broker remain outside the assurance demonstrated here. A fresh report binds a session and launch state. It cannot establish continuous freedom from memory compromise. The earlier exact TPM measurements and independent quorum checks remain necessary.

The service accounts and secret provisioning path must be outside the hostile OS. The guest cannot protect a key provided in plaintext by that OS. Explicitly verify memory-private guest boot, encrypted credential delivery, isolation of TPM state and traffic, non-clonability, no swap, absence of unmeasured entrypoints, and absence of test providers. The distribution includes no confidential boot image or key management infrastructure. A working TPM interface alone is insufficient.

Before deployment test physical launch and first secret release, changed image denial, copied disks on other guests, process and hypervisor restarts, revocation refresh, scheduled device changes, failover during an in-flight write, denial of debug and migration, cold-start latency, recovery objectives and independent security review. A new instance or endorsement pin outside the fixed set requires a reviewed migration.

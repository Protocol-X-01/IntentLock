# IL-G16 · witness assurance study

21 December 2026. Local Linux amd64 candidate. Manual review remains mandatory. Existing profiles and broker defaults are unchanged.

## What the tests exercise

The lab uses six separate Go TPM simulator processes. Four start as witnesses. Two provide new keys and fresh NV storage. Twelve local etcd members run the primary, spare and two regional clusters. Real Bubblewrap processes isolate signer calls. The test harness controls all credentials on one machine. Test-only provisioning and the simulator executable are excluded from the archive.

* A fresh 32-byte challenge binds the Council, roster, slot, operation, comparison conditions and scan flag. An ECDSA signature authenticates the challenge and result digest. Substituting two previously accepted responses prevents quorum.
* The signer parses a restricted transaction grammar locally. A deletion, duplicate write and cross-role write leave the ledger unchanged. The broker receives no witness storage credential. It still needs its own primary and regional clients.
* The signer writes a new content-addressed record, syncs the file and directory, extends a TPM SHA-256 NV index, and checks the resulting head before signing. A missing current record after disk rollback blocks signing and reinitialization. A failed operation can leave an unreferenced file or a committed update with no reply. Reconcile using the identical operation and live evidence.
* Replacement requires a candidate-device signature, two distinct custodian approvals, three matching retained locks and the new key's joined-state signature. A lost witness can be replaced without its cooperation. Rotation uses the same path. The exercise replaces the rolled-back witness, rotates a second healthy slot, checks old roster rejection, and then restores global state while the primary is offline. The original primary cannot resume after reconnection.
* Tests also cover signature substitution, stale requests, malformed input, role restrictions and write-once invariants. The source verifier checks modules, vet, eight shuffled race passes and fuzzing. The packaging script repeats the drill with the extracted binaries and isolated launcher.

## Operational limits

The hardware path requires the character device /dev/tpmrm0. Physical TPM access was unavailable to the test account. Hardware identity certification, physical separation, real key provisioning and independent administrators remain acceptance gates. Trust the pinned launcher and service accounts. A key signature alone cannot distinguish a simulator from physical silicon. Do not enrol an unverified public point.

NV extension protects the current history commitment. Files remain deletable by a storage administrator. This detects loss and withholds votes. It does not provide physical WORM retention or protect against a compromised TPM hierarchy that can redefine storage. Keep independent retained copies. Protect authorization material and restrict device access. Multiple compromised witness domains or compromised custody thresholds exceed this model.

Each write stores a complete image and advances NV. Bound usage to 4096 records per image, 1 MiB per state or maintenance envelope, 256 KiB of roster history and 64 transitions. Reserve headroom for metadata, serialized proofs and backups. A slow or failed store can cause unavailability. A partial rotation needs the same approved transfer to finish. Loss of a second retained host while locked may require offline incident response. No automatic rollback or emergency override exists.

Before production, validate power interruption at each persistence boundary, independent key certification, TPM wear and rate limits, credential rotation, forced-command configuration, monitoring, cross-host timing, disaster recovery and external review. No live cloud changes or hardware certification are claimed.

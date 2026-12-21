# IL-G17 · attested witness decisions

Linux amd64, new advisory profiles only. Read G16.md for isolation, storage and rotation, G15.md for global recovery and G14.md for regional transfer. Substitute intentlock-attested, history-attested-, /il17/, IL17_ and IntentLock/G17/. Do not migrate an existing namespace by editing pins. All reviews remain manual.

## Read-only host check

Run `./intentlock-attested probe` on a prospective host. It checks the firmware flags, nonzero SHA-256 PCRs, log accessibility and TPM resource-manager read commands without provisioning, writing NV or changing firmware. Nonzero exit means prerequisites are missing. A zero exit only identifies a potential candidate. The broker never accepts diagnostic output as evidence.

Provision only on a controlled witness host with a tested recovery path and separately managed TPM hierarchy credentials. Use independently verified boot media, approved signing keys, Secure Boot in user mode, signed kernel and initrd in a measured unified kernel image, kernel lockdown and a locked IMA measurement and appraisal policy that covers the service launch path, executable and critical dependencies. Review firmware, bootloader, kernel, policy, revocation database and executable provenance before choosing references. The implementation checks a narrow reproducible boot profile. It cannot enable these controls itself.

## Device enrolment

Use G16 isolation and NV provisioning with these changes.

* Provision a restricted, TPM-generated P-256 ECDSA/SHA-256 attestation key at 0x81010071. Require SHA-256 names, fixedTPM, fixedParent, sensitiveDataOrigin, userWithAuth, restricted, sign and noDA. Deliver its distinct random 32-byte password in the private ak.auth file. Keep the G16 auth file separate.
* Provision the witness key at 0x81010070 with the G16 curve, name and scheme. Clear userWithAuth and restricted. Require fixedTPM, fixedParent, sensitiveDataOrigin, sign and noDA. Its nonempty authorization policy must be the digest of a SHA-256 PolicyPCR session for the approved values of PCRs 0, 2, 4, 7, 10 and 11 in that order followed by PolicyPassword. A password session alone must fail. Never derive a trusted reference automatically from the host being examined.
* Establish device trust independently. Validate endorsement credentials and the attestation key's possession on the intended TPM. Verify the attestation key's public area, qualified name and its certification of the policy-bound witness key, with fresh challenges. Check key attributes and the exact policy digest before approving the pairing. Keep the evidence in an independent enrolment record. No automatic EK trust-store or manufacturer certificate validation is included. See [TPM certification](https://tpm2-tools.readthedocs.io/en/latest/man/tpm2_certify.1/) and [TPM quotes](https://tpm2-tools.readthedocs.io/en/latest/man/tpm2_quote.1/).
* Prepend Platforms to the canonical G16 Council. Supply four to twelve entries including every initial and replacement witness. Pin the Council independently at the broker and retain the G16 protected transport and role mapping. A new device outside this set requires a separately approved Council migration. The Council still has a 16 KiB file limit. Roster history is limited to 1 MiB and each plan must fit the maintenance envelope.

Each Platform has these ordered Go JSON fields. Use lowercase SHA-256 hex unless specified.

| Field | Independently approved reference |
| --- | --- |
| Witness, AK | Distinct compressed P-256 public points, 33 bytes each in hex |
| Qualified | 34-byte attestation key qualified name in hex including 000b and excluding the size prefix |
| Firmware | Exact TPM quote firmware version, unsigned 64-bit JSON integer |
| PCR0, PCR2, PCR4, PCR11 | Exact nonzero final SHA-256 values from approved firmware, driver, boot and kernel measurements |
| SecureTail | Ordered array of up to 32 SHA-256 event digests following the initial SecureBoot event in PCR 7 |
| IMAPrefix | Trusted nonzero PCR 10 value immediately before the signer measurement |
| Executable | SHA-256 of the approved signer binary |
| IMATail | Ordered array of up to 32 SHA-256 template digests following the signer measurement |

Use empty arrays for empty tails. Validate reference logs independently, including the complete history leading to each approved prefix. The profile expects PCR 7 to start at zero and first measure EFI_GLOBAL_VARIABLE SecureBoot as EFI_VARIABLE_DATA with value 1. It reconstructs the SHA-256 extension before applying the approved remaining events. PCR 10 must contain the little-endian ima-ng template with sha256 digest and the NUL-terminated path /signer. A different path, template, ordering or additional measurement changes the accepted state. See the [Linux PCR registry](https://uapi-group.org/specifications/specs/linux_tpm_pcr_registry/) and [IMA templates](https://docs.kernel.org/security/IMA-templates.html). This is exact reference verification. The broker does not ingest untrusted event logs or follow a moving baseline.

## Decisions and recovery

For each live positive vote the broker generates a new 32-byte challenge. The response contains a witness signature and a TPM quote binding the key, exact signed request and response, and signature. The broker independently verifies both signatures, quote type, safe clock flag, firmware, qualified signer, freshness challenge, exact SHA-256 selection and reconstructed PCR digest. Three of four valid current votes remain mandatory. Neither a cached reply nor an unauthenticated host report substitutes for an unavailable signer.

The service checks its key policy before opening the write path. A TPM policy session is required again at signing time. A change after persistence can leave a committed update without a vote. Reconcile identical operations using G15 procedures. Rotation candidate proofs, locks and joins carry quotes over their signed plans. Historical transition signatures certify that earlier transaction only. The next live request still requires fresh evidence.

On drift, stop using the affected host. Preserve external evidence and check for outstanding withdrawals. Replace one device at a time using three healthy retained signers and an independently approved standby. Never reset a PCR, clear an NV index, relax policy or adopt a rejected state as a baseline to restore availability. Schedule legitimate updates as new approved measurements and keys before changing active hosts.

Read STUDY.md for the verified scope and residual trust assumptions.

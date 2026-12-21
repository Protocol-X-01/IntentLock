# Witness TPM enrollment

## Enroll in a running Azure appliance

After [inventory](../INVENTORY.md) and independent verification, keep the exact measured guest running. Prepare an owner-only JSON authorization containing `PCRComposite` (lowercase SHA-256 hex), `Auth` (base64 of 32 random witness authorization bytes followed by 32 random NV authorization bytes), and `AKAuth` (base64 of a separate 32-byte witness AK authorization). The PCR composite is SHA-256 of the approved SHA-256 PCRs 0, 2, 4, 7, 10 and 11 concatenated in that order. Obtain the three authorization values independently of the guest. Save them for the later separately approved release. The enrollment envelope has no storage key, council, shield or hierarchy credential. This profile uses the existing empty owner authorization required by the OpenHCL collector.

Before inventory, assemble the composite on the relying verifier from the approved disk's reference, build manifest and initramfs. Supply a separately reviewed JSON document with `PCR0`, `PCR2`, `PCR4`, `PCR7`, `PCR10`, `SecurePrefix`, `SecureTail`, `IMAPrefix` and `IMATail`. Use independently authenticated firmware and IMA evidence for these values. The [firmware-log verifier](../../README.md#derive-the-pcr-7-firmware-reference) provides the Secure Boot prefix and tail. Use the PCR 10 value before measuring `/signer` as `IMAPrefix` and the reviewed SHA-256 event digests after that event as `IMATail`.

```sh
python3 appliance/azure-witness-reference.py --boot-reference reference.json \
  --boot-reference-sha256 "$BOOT_REFERENCE_SHA256" --manifest manifest.json \
  --initramfs guest.initrd --reviewed-measurements reviewed-measurements.json \
  --reviewed-measurements-sha256 "$REVIEWED_MEASUREMENTS_SHA256" > witness-reference.json
```

The command verifies the retained digests, extracts `/signer` from the measured initramfs, and checks that the reconstructed PCRs 7 and 10 match their independent pins. Use the output `PCRComposite` for the authorization envelope and `BootQuotePins` for the corresponding Azure inventory profile. `PlatformMeasurements` supplies the measurement fields for the witness platform entry once the protected guest's keys and firmware identity have been verified. Keep the two source references under independent custody.

```sh
umask 077
azure-release approve-witness --manifest-sha256 "$MANIFEST_SHA256" \
  --enrollment reviewed-enrollment.json --reviewer-seed /reviewer/seed \
  --authorization /trusted/witness-auth.json > witness-approval.json

azure-release enroll-witness --listen "$PRIVATE_PROVISIONER" \
  --enrollment reviewed-enrollment.json --approval witness-approval.json \
  --reviewer reviewer.pub --tls-cert provisioner.pem --tls-key /trusted/tls.key \
  --vcek vcek.pem --crl amd.crl --receipts /trusted/receipts \
  --authorization /trusted/witness-auth.json > witness-identity.json
```

`approve-witness` commits the reviewed PCR composite directly in the signed plan. The verifier first authenticates the fresh Azure boot evidence and then requires a separate OpenHCL TPM quote for all six witness PCRs with a challenge derived from that TLS session. The verifier opens the authorization file after both checks pass and consumes the approval before sending it. The guest rechecks the running composite before persisting keys. The OpenHCL TPM key certifies the new witness AK, which certifies creation of the PCR-bound witness key. The verifier checks both certifications and the live witness PCR quote against the same TLS session. The returned identity supplies `Witness`, `AK`, `Qualified` and `Firmware` for the [independently reviewed witness platform entry](../../../attestation/README.md#device-enrolment). An enrollment approval cannot authorize credential release. After successful enrollment the guest reconnects for a separate release approval while the boot provisioning window is open. Regenerate prior witness enrollment approvals in the new signing domain.

Authorize enrollment only for a fresh witness or an independently recorded pending enrollment. Keep the authorization values fixed across retries and require a fresh approval after any ambiguous result. The verifier consumes the approval even if it fails to receive the receipt. Treat missing persistent TPM state after enrollment as a recovery event and use the read-only maintenance check below. Confirm live OpenHCL certification support and TPM state continuity on the hosted profile during hardware acceptance.

## Maintenance enrollment and continuity check

Build `go build -mod=readonly -trimpath -buildvcs=false -o azure-enroll ./cmd/azure-enroll` from `appliance/azure-evidence`. Run `create` only in a trusted maintenance boot, with exclusive access to the intended TPM and an independently recorded authorization to enroll a new witness. The tool opens `/dev/tpmrm0` and requires an owner-only credential file. The file contains 32 random bytes each for the witness, NV index and attestation key, in that order, followed by zero to 32 bytes of existing hierarchy authorization. Use independently generated values and keep the storage key separate. The first 64 bytes map to `Auth`, the next 32 to `AKAuth`. The hierarchy credential stays with maintenance custody. The command outputs only public evidence.

Build and independently measure the final appliance first. Compute the PCR composite as SHA-256 over the concatenated final SHA-256 values of PCRs 0, 2, 4, 7, 10 and 11 in that order, including the approved Secure Boot and IMA histories. The maintenance boot may have different PCRs. The command uses the supplied composite to form the signing policy, and compares the TPM's trial result with an offline computation. The independent reviewer supplies a fresh unpredictable 32-byte nonce.

```sh
azure-enroll create "$APPROVED_PCR_COMPOSITE" "$REVIEWER_NONCE" /trusted/witness-auth \
  > witness-creation.json

azure-enroll verify "$APPROVED_PCR_COMPOSITE" "$REVIEWER_NONCE" \
  "$VERIFIED_WITNESS_AK_SPKI_SHA256" "$VERIFIED_WITNESS_AK_QUALIFIED_NAME" \
  < witness-creation.json
```

Authenticate the witness AK and qualified name through independent platform enrollment on the same protected TPM. The Azure OpenHCL AK used by the boot evidence collector is a separate identity. The creation certificate proves the authenticated witness AK signed a fresh assertion about creation of the policy-bound witness key. Establish the protected TPM provenance separately and verify a live witness signature and quote under the approved runtime PCRs. Import the verified `Witness`, `AK` and `Qualified` into the [reviewed witness platform entry](../../../attestation/README.md#device-enrolment). Use the verified witness key as `azure-release approve --witness`. Keep the public enrollment receipt distinct from the private credentials.

The command reserves witness key `0x81010070`, witness AK `0x81010071` and SHA-256 extend index `0x01500070`. Creation first persists the AK, then the witness key, then defines the initially unwritten index. A retry during the externally recorded pending enrollment requires the same credentials and PCR composite. A conflicting public template or inconsistent state stops enrollment. The command never evicts an existing key or writes a ledger entry. Once the independent record shows enrollment complete, use `check` in place of `create` for continuity checks. `check` fails if any of the three persistent objects is missing. A missing ledger after enrollment is a recovery event. Treat rollback to a previous written value as a separate threat requiring the external rollback acceptance checks.

To exercise the module with a private software TPM, set `IL_AZURE_SWTPM` to a trusted `swtpm` executable and run `go test -race -count=5 -shuffle=on ./...` from `appliance/azure-evidence`. The enrollment tests check certificate tampering, fresh nonces, wrong authorization, PCR drift, loss of connection between persistent writes and lack of mutation during continuity checks. Software TPM results establish command and policy interoperability. Azure firmware, protected TPM provenance and lifecycle continuity require a live acceptance run.

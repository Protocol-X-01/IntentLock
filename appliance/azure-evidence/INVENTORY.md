# Bootstrap Azure appliance enrollment

Use an inventory session to discover the chip, report identity, OpenHCL attestation key and VCEK before authorizing any credential release. Run both commands on the trusted provisioner and keep the capture in its private storage. A capture contains a guest response that still needs authentication, plus the relying party's original TLS-bound challenges.

Prepare a private inventory profile before boot. Its fields are `Product`, `Measurement`, `VMUniqueID`, `GuestPolicy`, `MinTCB`, `MinSVN`, `PermitProvisionalFirmware`, `PCR7`, `PCR10` and `PCR11`. Use an independently confirmed platform launch reference and the approved appliance boot measurements. Authenticate the VM identity independently and use the exact Azure HCL identity representation. A VM name, network address or identity supplied by the candidate capture cannot establish that pin. Microsoft documents `vmUniqueId`, Secure Boot, TPM status and the OpenHCL attestation key in the runtime claims. [Azure guest attestation design](https://learn.microsoft.com/en-us/azure/confidential-computing/guest-attestation-confidential-virtual-machines-design)

The reviewer signs the approved manifest and exact inventory profile in the inventory domain. The initial guest connection has a 45-second dial window. After it submits a signed inventory request's evidence it can reconnect within the 30-minute boot provisioning window. Run the verifier and obtain any independent endorsements promptly. Use disposable identities for hardware acceptance.

```sh
umask 077
azure-release approve-inventory --manifest-sha256 "$MANIFEST_SHA256" \
  --enrollment inventory-profile.json --reviewer-seed /reviewer/seed \
  --ttl 30m > inventory-approval.json

azure-release inventory --listen "$PRIVATE_PROVISIONER" \
  --enrollment inventory-profile.json --approval inventory-approval.json \
  --reviewer reviewer.pub --tls-cert provisioner.pem --tls-key /trusted/tls.key \
  --output /trusted/private-capture.json
```

The command creates a new owner-only file. It never stages credentials and requires neither a witness key nor a bundle. `UnverifiedHint` contains the reported product, chip and TCB. Use it only to select a candidate endorsement. Independently obtain the AMD VCEK and a current, signed CRL. The implementation does not contact endorsement endpoints. [Azure SNP report and VCEK validation](https://learn.microsoft.com/en-us/azure/confidential-computing/how-to-leverage-virtual-tpms-in-azure-confidential-vms)

```sh
azure-release verify-inventory --enrollment inventory-profile.json \
  --approval inventory-approval.json --reviewer reviewer.pub \
  --capture /trusted/private-capture.json --vcek candidate-vcek.pem --crl amd.crl \
  > candidate-enrollment.json
```

This command requires the same signed approval, a capture less than 30 minutes old, valid endorsements, two authenticated SNP reports and an authenticated quote for the original fresh challenges and measured PCR profile. It combines the authenticated hardware fields with the independent pins and outputs a candidate enrollment. The capture's nonce pair and timestamp are trustworthy only while the original file stays in the relying party's custody. Review the candidate independently before signing a separate release approval. Follow the [witness TPM enrollment procedure](enrollment/README.md) separately for the witness key and its own attestation key.

# Cloud hardware acceptance

## Select a host

Use an AMD Azure Confidential VM for the first probe. Check subscription quota, the exact SKU listing and regional deployment eligibility. On 21 December 2026 the test subscription omitted `Standard_DC2as_v5` in UK South and Azure rejected deployment in West Europe at validation. Italy North accepted the same SKU. Select the **Confidential virtual machines** security type and enable Secure Boot and vTPM. Use a supported Gen2 Linux image, an isolated test network and disposable credentials. Microsoft documents an AMD SNP-protected vTPM and a hardware-signed boot report that binds the vTPM attestation public key through the HCL runtime claims. [VM series](https://learn.microsoft.com/en-us/azure/confidential-computing/virtual-machine-options) · [Protected vTPM](https://learn.microsoft.com/en-us/azure/confidential-computing/virtual-tpms-in-azure-confidential-vm) · [Attestation evidence](https://learn.microsoft.com/en-us/azure/confidential-computing/how-to-leverage-virtual-tpms-in-azure-confidential-vms)

AWS lists SEV-SNP and NitroTPM for `m6a.large`. Leave AWS as a secondary probe until both features are verified on the same boot and their evidence establishes the required TPM-to-workload binding. EC2 documents VCEK on SNP Dedicated Hosts and VLEK on shared tenancy. The appliance verifier currently enrolls a VCEK. [EC2 security specifications](https://docs.aws.amazon.com/ec2/latest/instancetypes/gp.html#gp-security) · [EC2 SNP requirements](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/sev-snp.html) · [NitroTPM requirements](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/enable-nitrotpm-prerequisites.html)

For the existing QEMU profile, AWS Samples demonstrates customer-run QEMU SNP guests on EC2 M6a and M7a bare metal with a custom host kernel. Treat this as a lab lead and confirm support and capacity for the exact SKU. On an allocated candidate, verify `/dev/sev`, `/dev/kvm` and signed VMPL 0 guest reports before launching the appliance. Qualify a protected TPM endpoint for the inner guest independently. A TPM exposed to the outer EC2 instance does not establish TPM isolation from the outer operating system for a customer-launched guest. [AWS bare-metal SNP sample](https://github.com/aws-samples/howto-runtime-attestation-on-aws)

## Probe the Azure instance

1. Confirm the VM SKU and security settings through the control plane. Record the exact image version, region, boot generation, kernel and tool versions. Check the guest exposes a TPM resource-manager device and can read SHA-256 PCRs 7, 10 and 11 with `tpm2_pcrread sha256:7,10,11`.
2. From an independent verifier, issue two different random 64-byte challenges. Submit each through the OpenHCL vTPM request interface and retain its complete HCL envelope. The Italy North host responded asynchronously. Poll within a fixed deadline for the corresponding `user-data` claim before collecting each result. The probe saw the previous signed envelope on an immediate read. [OpenHCL request and response flow](https://github.com/virtee/snpguest/issues/116)
3. Verify both raw SNP reports against the AMD endorsement chain obtained outside the guest and check VMPL 0, the VCEK signature and reported TCB correspondence. The tested profile commits the SHA-256 hash of the HCL runtime claims in REPORT_DATA. Verify that hash and require the exact challenge in the signed claims. Check that the first report fails against the second challenge. Use the AMD-signed initial boot report to authenticate the vTPM AK, then verify a fresh AK quote for PCRs 7, 10 and 11. Check that the boot and fresh SNP reports share the chip identity, report ID and launch measurement. The Italy North host reported a Genoa endorsement, so select the AMD chain from verified platform evidence. Retain the evidence in restricted storage because it can identify the VM or hardware.

An Ubuntu probe demonstrates platform capabilities. The production witness broker and secret release remain disabled during this probe.

## Verify an Azure capture offline

Build the [Go evidence verifier](azure-evidence) with Go 1.27.4. On the verifier, supply a trusted enrollment with the exact SNP chip ID, report ID, launch measurement, guest policy, AMD product, VCEK DER digest, vTPM AK SPKI digest, VM identity, TCB and SVN floors, and SHA-256 PCR values for PCRs 7, 10 and 11. Obtain the AMD CRL independently and supply it in DER format. The verifier checks revocation and freshness against the local clock. Provisional firmware is refused by default. A reviewer can explicitly permit it while retaining the committed, reported and launch TCB floors.

```sh
cd appliance/azure-evidence
go build -trimpath -buildvcs=false -o azure-evidence .
./azure-evidence policy.json boot.hcl fresh.hcl vcek.pem amd.crl quote.msg quote.sig "$SNP_CHALLENGE_HEX" "$TPM_CHALLENGE_HEX"
```

The policy keys are `Product`, `Chip`, `ReportID`, `Measurement`, `VCEKSHA256`, `AKSHA256`, `VMUniqueID`, `GuestPolicy`, `MinTCB`, `MinSVN`, `PCR7`, `PCR10`, `PCR11` and optional `PermitProvisionalFirmware`. Encode digests and hardware identifiers as hex strings, and encode the SNP guest policy bitfield, packed TCB and SVN as JSON integers.

The relying service issues and tracks the 64-byte SNP challenge and the independent 32-byte TPM challenge outside the guest. Pass its expected challenges to this command. Use one invocation per challenged evidence pair. Session issuance, single-use consumption, workload reference derivation and credential release belong to the appliance integration.

The retained Italy North fixture uses enrollment values observed in the lab. These reproduce the probe for regression testing. Production enrollment needs independently approved workload measurements. To exercise both live responses and negative cases, set `IL_AZURE_EVIDENCE_FIXTURE` to the private capture directory and run `go test -race ./...`.

## Build and measure the Gen2 image

[azure-image.py](azure-image.py) wraps the independently rebuilt kernel and existing immutable witness initramfs in a systemd Unified Kernel Image. The fixed VHD contains only the boot ESP. The initramfs carries the witness and its public boot policy, and PID 1 remounts its root read-only before it checks for provisioning hardware. The mutable ledger belongs on a separate volume.

Provide a trusted toolchain JSON object keyed by `python`, `ukify`, `stub`, `measure`, `sbverify`, `sfdisk`, `mkfat`, `mmd`, `mcopy`, `faketime` and `qemu-img`. Each entry supplies an absolute `path` and a hex `sha256`. Use matching systemd versions for the stub, ukify and the measurement tool, and use Python with pefile. The command checks the appliance manifest digest and its referenced files in both stages.

```sh
python3 appliance/azure-image.py --toolchain tools.json compose \
  --image "$APPLIANCE" --manifest-sha256 "$MANIFEST_SHA256" --output unsigned

# Sign unsigned/witness.unsigned.efi with the approved UEFI signing service.
# Enter the independently approved SHA-256 of the returned signed UKI and certificate.
python3 appliance/azure-image.py --toolchain tools.json pack \
  --image "$APPLIANCE" --manifest-sha256 "$MANIFEST_SHA256" \
  --uki witness.signed.efi --uki-sha256 "$SIGNED_UKI_SHA256" \
  --certificate boot-ca.pem --certificate-sha256 "$CERTIFICATE_SHA256" --output image
```

`image/reference.json` commits the final signed UKI, fixed 96 MiB VHD and measured sections. The calculation reads the signed UKI sections and invokes systemd-measure for PCR 11 at entry to the initramfs. Compare two independently built unsigned UKIs and both packaged VHDs with the same independently signed input. Package signing is a separate release operation. [systemd-measure](https://www.freedesktop.org/software/systemd/man/262/systemd-measure.html) · [Azure VHD format and alignment](https://learn.microsoft.com/en-us/azure/virtual-machines/linux/create-upload-generic)

Retain the approved reference digest on the relying verifier. Verify the actual fixed VHD before staging it and repeat against the downloaded upload. The command extracts the signed EFI application from its boot partition, verifies the expected signing certificate and independently recalculates the measured sections and PCR 11.

```sh
python3 appliance/azure-image.py --toolchain tools.json verify \
  --disk witness.vhd --reference reference.json --reference-sha256 "$APPROVED_REFERENCE_SHA256" \
  --certificate boot-ca.pem
```

Use [azure-uki-smoke.py](azure-uki-smoke.py) with OVMF configured for Secure Boot and a lab-enrolled certificate. Pass the expected PCR 11 digest from the independent reference as a console marker. The console check verifies the local fixture. Live acceptance has to use a nonce-bound TPM quote and an independently approved reference. For Azure, enroll the approved public signing certificate in the image version's UEFI security profile and check the deployed trust database before any credential release. [Azure custom UEFI keys](https://learn.microsoft.com/en-us/azure/virtual-machines/trusted-launch-secure-boot-custom-uefi)

## Build the Azure guest kernel and collector

Run `kernel-build.sh LINUX_ARCHIVE SHA256 OUTPUT azure` to add built-in Hyper-V VMBus, SCSI storage and IPv4/netvsc support to the module-free profile. Use `build.py --kernel-profile azure` with the independently pinned kernel and extract-ikconfig tool to validate those drivers in the embedded config and include the static `/azure-collect` executable in the measured initramfs. The build keeps the existing lockdown, TPM and IMA requirements. [Azure Linux driver requirements](https://learn.microsoft.com/en-us/troubleshoot/azure/virtual-machines/linux/troubleshoot-lis-driver-issues-on-linux-vms)

The collector uses the Linux TPM resource manager and the OpenHCL report and request indices. It takes the relying service's 64-byte SNP challenge and independent 32-byte TPM challenge as hex strings. It takes an exclusive collection lock, waits within a fixed deadline for the matching HCL runtime claims and obtains an AK quote for SHA-256 PCRs 7, 10 and 11. It outputs the initial HCL envelope, fresh envelope, quote and signature as base64-valued JSON fields. The relying verifier still authenticates these bytes against its enrollment. [Azure guest-attestation data format](https://github.com/MicrosoftDocs/azure-docs/blob/main/articles/confidential-computing/guest-attestation-confidential-virtual-machines-design.md)

For a TLS provisioning connection, `openhcl.SessionChallenges` derives distinct SNP and TPM challenges from the completed TLS 1.3 handshake, the approved manifest digest and a verifier nonce. Both peers must authenticate the session, and the verifier must consume its nonce once. The retained-capture tests exercise asynchronous HCL refresh. Set `IL_AZURE_SWTPM` to a pinned software TPM executable to exercise the NV and quote wire commands locally.

## Qualify the appliance

The existing profile uses a customer-signed SNP launch identity, a specific QEMU/OVMF direct-kernel measurement, `/dev/sev-guest` and two dedicated virtio console connectors. Qualifying Azure requires its own reviewed provider profile. Start with a reproducibly built Gen2 image in a private Azure Compute Gallery. Independently derive the expected boot chain for that image. Enforce immutable root content and authenticated coverage of the EFI loader, kernel, command line, initramfs, witness executable and security policy. The hardware report, approved paravisor, TPM event log and IMA measurements must form a verifiable chain to those exact artifacts. [Confidential VM gallery images](https://learn.microsoft.com/en-us/azure/confidential-computing/create-confidential-vm-from-compute-gallery)

The Italy North report had its SNP author-key flag clear and SMT enabled. The existing QEMU profile requires a pinned customer author key and disallows SMT. The probe confirmed attested vTPM identity and NV continuity across a restart. TPM clone and rollback resistance and workload-specific attestation-gated release require separate live qualification.

The configured Azure image includes the Hyper-V drivers and OpenHCL collector and enters its private-network boot path. Keep production enrollment gated until the exact hosted image supplies an authenticated quote and both a matching and an altered image have exercised that path. [Azure Linux imaging requirements](https://learn.microsoft.com/en-us/azure/virtual-machines/linux/create-upload-generic)

Use [Azure appliance inventory](azure-evidence/INVENTORY.md) to authenticate hardware identity for the exact hosted appliance before signing its credential release. Provide independently approved measurements, an independently authenticated VM identity and current AMD endorsements.

## Exercise the private release protocol

The [TLS release protocol](azure-evidence/provision/PROTOCOL.md) describes the guest-initiated connection. Build the Linux provisioner with `go build -trimpath -buildvcs=false -o azure-release ./cmd/azure-release` from `appliance/azure-evidence`. The reviewer uses `azure-release approve` with the reviewed manifest digest, enrollment file, independently enrolled `--witness` key, `--ledger-head`, bundle and private reviewer seed. The provisioner uses `azure-release serve` with the approval, enrollment, public reviewer key, TLS identity, endorsements, private bundle path and persistent private receipt directory. The listener requires an explicit private IPv4 address or loopback address. The production release command opens the bundle only after it verifies the fresh hardware evidence.

To build the connected Azure boot profile, pass `--kernel-profile azure --azure-boot boot.json` to `appliance/build.py`. The policy JSON has `Address` (guest RFC 1918 IPv4 CIDR), `Provisioner` (same-subnet private IPv4 address and port), `ServerName` (TLS certificate SAN), `Ledger` (lowercase GPT partition UUID), `Reviewer` (hex Ed25519 public key), `Operator` (same-subnet private IPv4 address for the broker), `OperationPort` (decimal TCP port as a string) and `Certificate` (base64 DER provisioner leaf certificate). These values are measured in the initramfs. The signed release plan supplies the witness pin after independent measurement and enrollment. Reserve the same guest IPv4 address on the Azure NIC and keep the provisioner in that subnet. The guest requires a unique netvsc interface and a unique matching ledger partition. It adds no default route. [Azure private IP assignment](https://learn.microsoft.com/en-us/azure/virtual-network/virtual-networks-static-private-ip-arm-ps)

The guest uses `provision.Receive` with those pins, the OpenHCL collector and the existing witness staging logic. Use an `AzureEnrollment` digest for a single exact enrollment or the `AzureContinuity` and `Instance` pins from `azure-release continuity-pins` for a witness expected to survive boot report ID rotation. With continuity enabled, use `azure-release approve --continuity` for release and authenticate the current boot before signing every new approval. The exact enrollment verifies the report ID, product, chip, launch measurement, VCEK, protected TPM AK, and the Azure TCB and SVN floors. The guest acknowledges the bundle after sealing the credentials and binding the enrolled TPM witness key to the council policy.

Before live release, use [same-boot Azure witness enrollment](azure-evidence/enrollment/README.md#enroll-in-a-running-azure-appliance) on the appliance's protected TPM, prepare the data disk, and independently confirm the hosted PCR reference. Tests cover synthetic staging and software-TPM witness enrollment over TLS, fail-closed replay of captured Azure reports, isolated network setup, and the measured image refusing to provision in QEMU without its assigned hardware.

## Exercise the private operations channel

Deploy the [Azure broker and connector](azure-evidence/OPERATIONS.md) to the measured `Operator` address. Confirm the guest reports that operations are ready after provisioning. Issue an authorized `init` on a disposable, unwritten ledger and use an independently authorized `inspect` session to check its state. Use a role permitted by the enrolled council to commit an expendable transaction. Obtain a fresh result with the normal broker call path and verify the witness signature and TPM quote against the council. Exercise denial with an unauthorized source and an unenrolled role, and confirm no transaction from either request appears. A failed or interrupted response can follow a durable commit, so inspect and reconcile state before retrying.

Require the verifier to bind the live evidence to the TLS session before release. Verify that the AK and witness key belong to the enrolled protected TPM and that its persistent NV state survives supported restarts. Exercise restoration of an older disposable ledger and the provider's applicable clone, snapshot and recovery operations. Record which TPM operations the provider forbids and what happens to the AK, witness key and NV state on each supported lifecycle path. Keep the profile ineligible for release if key continuity or rollback resistance cannot be established.

After initialization or an authorized commit, run `intentlock-appliance checkpoint SLOT WITNESS` using the Azure connector and authorized inspect role. The command verifies a fresh nonce, the enrolled witness signature and runtime TPM quote before emitting `Checkpoint` and `Proof`. Retain that public evidence under independent verifier custody before any planned restart. After each new boot, verify fresh inventory, compare the continuity pins to the original values and sign a new release approval with `--continuity --ledger-head` using the retained `Checkpoint.Head`. Confirm the witness resumes on the current disk. Exercise an older disposable disk under a separate approval for the same retained head, keeping the same VM and guest state. Require `azure-release serve` to exit with status 43 and print `Attested guest refused the approved ledger state`. Record the refusal and independently confirm the disk and TPM attachment for the negative case. Reconcile any ambiguous commit before the reviewer signs another approval.

Use the [Azure acceptance runner](AZURE-ACCEPTANCE.md) to check a fresh authenticated quote for the altered boot, then require an approved release acknowledgement and a protected read from the matching guest. Demonstrate refusal with stale or revoked endorsements, mismatched TPM evidence and rollback. Confirm that relay loss, reboots and regional and global recovery produce the required outcomes. Record guest identity, boot measurements, TCB, verifier result and receipt for each run. Keep private keys and bundle bytes out of the evidence. Use the [native acceptance contract](README.md#acceptance) when customer-controlled launch firmware and signed launch identity are required.

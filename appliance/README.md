# Reproducible confidential witness appliance

The Linux amd64 image contains a static IL-G18 witness executable and a public boot policy. PID 1 mounts its root read-only and checks for SNP and TPM devices. A successful provisioning exchange makes the memory-backed credential mount read-only before witness traffic begins. The witness ledger uses its own encrypted backing records on an ext4 volume.

## Build and measure

Use the pinned IL-G18 workspace and Go 1.27.4. Supply appliance/build.py with --kernel, --kernel-sha256, --policy and --output. Use a trusted kernel with SNP guest, TPM resource manager, virtio PCI and console, virtio block, ext4, tmpfs and devtmpfs support built in. The image has no userspace module loader. The compact public policy contains Provisioner then Witness, with the 32-byte Ed25519 public key and the 33-byte compressed P-256 witness key as lowercase hex. Use a new output directory.

Rebuild independently. The manifest commits the kernel, initramfs and executable. Run appliance/measure.py against both outputs on a trusted verifier. Pin the entire measurement tool installation and the single SNP-capable firmware ROM. Supply the exact vCPU model and count, guest features and kernel command line. Verify the resulting reference against the live signed AMD quote during hardware acceptance. The measured launch must cover command line, kernel and initramfs. [SNP reference measurement tool](https://github.com/virtee/sev-snp-measure)

Expose /dev/vda as the dedicated ext4 ledger, a virtio console port named intentlock.provision as the duplex provisioning connector and a separate port named intentlock.witness as the operations connector. Verify this layout on the guest. Provision the TPM witness and NV state independently as described in G17 and G18. Require a protected TPM path and a non-clonable, rollback-resistant TPM service. Use vetted OVMF, signed boot components and an IMA policy consistent with G17. [Linux SEV guest interface](https://docs.kernel.org/virt/coco/sev-guest.html)

## Approve and release

Run appliance/approve.py independently with --measurement, --target, --seed and --output. The reviewer checks the guest identity, chip, ID key, launch digest, firmware and endorsement baseline against independent evidence. The target extends the G18 Guest schema with an AuthorKey field appended after MinVersion. It contains the 48-byte SHA-384 author-key digest in lowercase hex. The verifier requires an author-enabled VCEK report and checks both key pins. The short-lived approval binds the manifest and the complete target. Distribute the trusted reviewer public key separately. Use a separate key for provisioning.

Run the following on the trusted provisioning system with IL18_ENDORSEMENTS set as in G18.

    intentlock-appliance release /trusted/connect-provision /trusted/approval.json "$MANIFEST_DIGEST" "$REVIEWER_KEY" /trusted/provisioner.seed </trusted/bundle.json

Supply compact canonical JSON with Auth, AKAuth, Storage, Policy and Shield in order. All five fields are base64. The first three are the G18 credential bytes. Policy and Shield contain the canonical G18 files. Keep the bundle on the independent trusted provisioner. Release sends credentials only after verification of the hardware quote bound to the fresh TLS channel. The guest verifies the provisioner's signature and acknowledges staging for that boot.

Use the appliance build as the broker on the witness connector, with the included pinned intentlock, intentlock-trial, intentlock-vault and etcdctl files beside it. Its workflow commands use the IL-G18 protocol with the extended guest schema. The previous G18 broker cannot verify these author-enabled reports. Use the init role before inspecting a fresh ledger. Reboot requires fresh provisioning. Recovery of the same ledger needs the existing per-witness storage credential. Investigate an ambiguous release before retrying.

## Acceptance

Run appliance/verify.sh with the kernel, digest and policy to repeat the local checks. Hardware acceptance requires an approved SNP guest and a changed SNP guest with functioning transport paths, a protected TPM, independent endorsements and deliberately enrolled disposable identities. Run appliance/accept.sh with separate connector and inspection executables and a separate signed approval for the altered guest. The second approval uses the original approved launch digest and the altered fixture's independently verified chip, instance and endorsement. Keep the same public boot policy in the altered fixture so the verifier can authenticate its channel. The audit-launch command sends no bundle. Exit 42 means a fresh, authenticated report matched the other pins and differed in launch measurement. The runner requires that specific result. The matching inspection wrapper must return the policy-bearing G18 JSON and may initialize a newly enrolled witness. Establish both connectors reach the intended guests before comparing results. A timeout alone cannot establish that a changed measurement was rejected.

Run live tests for fresh boot and repeat provisioning, a changed measurement, expired or revoked endorsements, a copied and a rolled-back encrypted ledger, a missing TPM, relay loss during release and G18 regional and global recovery. Record pass or fail with the measurement, firmware, TCB and guest identity. Keep bundle and credential bytes out of logs. Test the physical isolation of both confidential memory and the TPM service before promotion.

The local fixture uses a stock Intel-host kernel and QEMU software emulation. It demonstrated immutable boot and refusal without SNP devices. It did not establish production firmware or TPM compatibility.

See [Cloud hardware acceptance](CLOUD-ACCEPTANCE.md) for the Azure capability probe and the evidence required to qualify a managed-cloud appliance profile.

## Build the appliance kernel

The checked-in fragment selects built-in SNP, TPM CRB, virtio console, block and ext4 support. It disables modules, swap, kexec and /dev/mem and selects early kernel lockdown. Verify the source release signature independently. Supply the verified archive digest to the build script. Pin GCC, binutils, make and build dependencies for any reproduction claim.

    bash appliance/kernel-build.sh /trusted/linux.tar.xz "$SOURCE_DIGEST" /build/kernel

The build writes the resolved configuration and checks the effective options before compiling. For a hardware candidate, pass --hardware to appliance/build.py with --ikconfig-tool pointing to independently pinned Linux scripts/extract-ikconfig and --ikconfig-tool-sha256. This checks the built kernel's embedded configuration. The ordinary QEMU smoke run can use a stock kernel.

On an SNP boot with TPM present, PID 1 installs a one-time IMA executable measurement rule and executes the immutable signer inode before trying to bind the witness signing key. Verify the resulting measurement against the G18 profile on actual hardware. The build does not provision IMA appraisal signing keys or establish the firmware's production Secure Boot trust database. Those remain part of physical acceptance.

For kernel qualification, run appliance/kernel-verify.sh with both kernel outputs, the approved extract-ikconfig executable and its digest, and the lab public policy. The smoke test attaches a disposable ext4 volume and two numbered virtio console ports. It requires the guest to observe those devices and then refuse provisioning because the emulator lacks confidential hardware.

For the local IMA check, set IL19_SWTPM to the absolute path to a trusted swtpm executable before running kernel-verify.sh. The second QEMU boot attaches an ephemeral software TPM through a CRB device. It verifies the /signer ima-ng SHA-256 template in the kernel log and independently computes the expected single extension of SHA-256 PCR 10. It must observe that exact PCR value and still refuse provisioning without SNP. This test exercises the compiled kernel, guest TPM driver and actual boot agent.

### Discover a fresh SNP report ID

For a fresh guest, prepare a target with an empty Instance. Keep the other target fields pinned independently, including chip, launch digest, launch ID key and VCEK. Sign this target using appliance/approve.py with --inventory. The inventory approval uses its own signature domain and cannot authorize secret release.

    intentlock-appliance inventory /trusted/connect-provision /trusted/inventory.json "$MANIFEST_DIGEST" "$REVIEWER_KEY" "$PROVISIONER_PUBLIC_KEY"

The verifier checks a fresh TLS-bound report against every existing pin and prints the completed target JSON with the observed report ID. The inventory command takes the provisioner's public key and closes the connection before sending any provisioning frame. Reconnect to the same boot through the release connector after independently approving the completed target. A relaunch that changes its report ID requires fresh inventory and review.

### Launch the measured QEMU profile

Use the single-ROM SNP mode from measure.py with a reviewed SNP-capable OVMF image. Supply the same ROM to launch.py along with the measurement reference, image directory, versioned Q35 machine, pinned QEMU executable digest, raw ext4 ledger and both socket paths. This profile fixes the command line, guest features, CPU topology and measured direct Linux boot. The reference calculation does not model a separate pflash variable store. Previous records that include a separate Vars field are refused.

Provide the binary AMD ID block and authorization structure signed by your independent launch authority. The ID block must contain the reference measurement, version 1, a positive security version and policy 0x120100. Launch firmware validates the signatures. Review the ID-key digest used in guest enrollment before applying credentials. Keep the raw TPM command transport outside the hostile host's control. The launcher accepts an authorized backend socket, while device ownership and isolation need separate hardware evidence. [AMD SEV enablement guide](https://docs.amd.com/api/khub/documents/INrngTffrROOjZQGHd~2zw/content)

Use launch.py --help for the arguments. With --print-command it validates the inputs and prints JSON argv without running QEMU. Initiate hardware launch only after independently approving the boot reference. The runner has no software-virtualization fallback. The development host cannot exercise the KVM SNP path.

### Create the launch identity offline

Run appliance/identity.py from a trusted signing environment with the pinned sev-snp-measure Python package and cryptography installed. Provide --reference, --id-key, --author-key, --guest-svn, --family-id, --image-id and a new --output directory. Supply distinct, owner-only P-384 PEM keys. The family and image identifiers are 16-byte lowercase hex values. Choose a positive SVN that meets the enrollment policy. The signer writes the public ID block, authorization structure and both SHA-384 key digests. Keep the private keys on the signing system.

Convey the approved ID and author digests independently to the launcher as --id-key-sha384 and --author-key-sha384. It verifies the ID signature over the block and the author signature over the ID public key before constructing the launch arguments. Use the reviewed ID key digest in SNP enrollment. The offline check exercises the format and key policy. Firmware acceptance is verified during live launch. [AMD SNP firmware ABI](https://docs.amd.com/api/khub/documents/NJQrpYY7KZGtlxDEdBGtzA/content)

### Connect inventory and release

Use an owner-controlled executable wrapper for each role. It can forward standard input and output with the included Unix socket connector.

    #!/bin/sh
    exec /opt/intentlock/connect.sh /run/intentlock/provision.sock

Keep the socket in a private directory. Use a separate wrapper for witness operations and point it at the operations socket. Each wrapper opens one connection and preserves the byte stream. Neither role requires a shell or login inside the guest. The connector requires socat and fails if its socket is missing. Use the inventory and release commands on separate connections to the provisioning port.

Run appliance/relay-check.py against a locally built appliance directory to reproduce the two-session QEMU test. It builds a disposable fixture with synthetic keys and attestations. The shipped appliance kernel, QEMU virtio transport, the Unix connector and TLS are exercised. The fixture uses signed synthetic attestation and a disposable bundle. It runs the production provisioning handler and credential staging routine, verifies an empty tmpfs after inventory, then verifies the five owner-only files and read-only enforcement before acknowledgement. The hardware TPM binding step remains in the production path and requires live acceptance.

### Derive the PCR 7 firmware reference

Build the offline verifier with `go build` in appliance/pcr7. Give it the binary TCG firmware log and the SHA-256 PCR 7 value from an independently authenticated TPM reading or quote. The verifier replays the log to that value, requires measured Secure Boot enablement and checks that TPM-measured UEFI keys authorized execution. The log alone supplies no trusted PCR anchor. Review the actual platform and key databases against your policy before adopting the result.

Use the returned SecureTail in the existing platform field and append SecurePrefix after IMATail in the canonical platform record. SecurePrefix commits any earlier PCR 7 events. The appliance still reconstructs the enabled SecureBoot event itself. For orderings with SecureBoot first, the prefix is 32 zero bytes. Legacy platform records without SecurePrefix use the same zero prefix. [TCG PC Client Platform Firmware Profile](https://medias.cdn.trustedcomputinggroup.org/production/TCG_PC_Client_Platform_Firmware_Profile_Version_1_06_Revision_52_pub_3_1184065dfc.pdf)

The development host's bundled OVMF.amdsev.fd did not boot the signed Linux capture fixture through the direct-kernel path in software emulation. Treat its computed launch digest as a lab reference. For hardware acceptance, identify the exact approved SNP ROM and demonstrate measured kernel and initramfs loading, kernel lockdown, the authenticated PCR 7 reference and the protected TPM interface before releasing a test bundle. The successful Secure Boot lab used a different firmware profile with a disposable variable store.

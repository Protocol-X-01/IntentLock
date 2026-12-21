# Run the Azure appliance acceptance cases

Prepare two disposable guests with distinct identities, ledger disks and provisioning listener addresses. Build and independently measure both UKIs. For the altered case, change a measured deployment setting such as the provisioner port while retaining the same kernel, signer and Secure Boot trust. Sign both UKIs through the approved boot signing service. Use the `reference.json` generated for each final signed disk. Independently review the full set of quoted PCR values and platform identity for each guest. The UKI can affect PCR 4, and the Linux IMA boot aggregate incorporates that register, so each guest needs its own PCR 10 reference. [Microsoft measured UKI example](https://techcommunity.microsoft.com/blog/linuxandopensourceblog/building-trust-into-os-images-for-confidential-containers/4096232) · [Linux IMA boot aggregate](https://github.com/torvalds/linux/blob/master/security/integrity/ima/ima_crypto.c)

The [hosted deployment plan](AZURE-HOSTED.md) covers the private gallery inputs, disk pairing, sequential deployment under the observed quota and final cleanup.

Use `azure-release approve --ledger-head empty` for the approved guest with its disposable private bundle and fresh ledger. Use `azure-release approve-audit --baseline-pcr11 "$APPROVED_PCR11"` for the altered guest. Supply the altered manifest SHA-256, its independently reviewed enrollment file, and the reviewer seed. The audit approval binds the verified altered fixture and the approved image's PCR 11 baseline. The verifier authenticates the altered guest against its full signed enrollment and checks that its measured PCR 11 differs from the signed baseline. The audit requires no witness enrollment or bundle and cannot authorize credential release. Regenerate any earlier audit approval in the new audit signing domain.

Provide one private JSON plan to `python3 appliance/azure-accept.py PLAN.json`. The runner starts each provisioner in order. Both fixtures must be ready to connect to their respective private listeners. Boot or retry each guest within its bounded provisioning connection window. Use trusted, absolute paths for all files and executables. Store the plan and the evidence on the verifier.

| Plan field | Value |
| --- | --- |
| `ReleaseTool` | Built `azure-release` executable |
| `ApprovedReference`, `AlteredReference` | Separate signed-disk `reference.json` files |
| `PolicySHA256` | Independently held SHA-256 of the approved witness council JSON |
| `Audit` | Altered guest settings with `Listen`, `Enrollment`, `Approval`, `Reviewer`, `Certificate`, `Key`, `VCEK`, `CRL` |
| `Release` | Approved guest settings with the same field names plus `Bundle` and `Receipts` |
| `MatchingInit`, `MatchingInspect` | Trusted fixed-role executables for the approved witness, using the normal Azure operation path |
| `AlteredInspect` | Trusted fixed-role executable for the altered witness that reports broker refusal with exit 1 and empty stdout |
| `StartApproved` | Optional trusted executable for a sequential run. Invoke it after the altered audit and refusal. It can retire the altered guest, start and enroll the approved guest, and prepare its release approval. |

`Listen` is the private address and TCP port measured into each guest. `Reviewer` points to the public reviewer key file. `Key` is the provisioner's private TLS key. The `MatchingInit` and `MatchingInspect` executables call the matching guest through the Azure broker with independent role keys. Initialization must target a fresh disposable ledger. `MatchingInspect` returns the normal witness state JSON containing `/il18/meta/policy`. When an initialization outcome is ambiguous, inspect the ledger and resolve the state before rerunning. The runner never retries the release or initialization.

The runner requires the verifier to authenticate a fresh quote for the altered image before it accepts an operations refusal for that fixture. Only then can it start the approved release, require the staging acknowledgement, initialize the witness and check that a protected read returns the expected council digest. It prints the local signed-disk commitments, both PCR references and the verified council digest. Record the exact image versions and attached disks separately from the Azure control plane. Verification failures and timeouts stop the run. The currently retained Azure platform capture cannot satisfy a fresh session.

Run the remaining [cloud hardware tests](CLOUD-ACCEPTANCE.md#exercise-the-private-operations-channel) for transaction evidence, restart, clone and rollback using separate disposable credentials. The runner leaves provider resources and credentials under operator control.

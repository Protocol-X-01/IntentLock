# IL-G17 · attestation evidence and limits

21 December 2026. Local engineering candidate. Previous deployments and broker defaults remain unchanged.

## Tests

The Linux harness uses six independent TPM simulator processes, twelve etcd members and real isolated signer processes on one machine. The simulator extends synthetic events in the SHA-256 bank before creating the witness key. A separate Python fixture measures the actual signer binary and assembles the reference events. Go reconstructs the selected reference digest and verifies TPM-generated ECDSA quotes. The simulator and provisioning harness are excluded from the distribution.

| Scenario | Required observation |
| --- | --- |
| Live operation and site transfer | Accept fresh, matching evidence |
| Two captured successful replies replayed | Withhold review |
| Signed but wrong firmware, qualified name, challenge, clock flag, PCR choice or digest | Reject |
| Extra bytes in an otherwise signed quote | Reject |
| Changed firmware, boot, executable, runtime prefix or suffix reference | Reject |
| Delete the current witness record and retry enrolment | Refuse, retain quorum with three healthy witnesses |
| Two consecutive membership changes | Require attested candidate, lock and join proofs |
| Global recovery after key changes | Preserve withdrawals and fence the original primary |
| Password-only attempt at signing | Refuse even before drift |
| Extend PCR 10, 7 and 11 on three separate devices | A direct TPM policy session with the valid password fails after each change |
| First affected witness, then second | Continue at three votes, withhold below three |

The direct TPM exercise in the test-only executable uses the simulator Unix socket, bypasses the service's local preflight and confirms a healthy signing control immediately before drift. It tests measurement changes under a hostile caller. It does not simulate a complete kernel compromise. The independent verifier tests construct correctly signed invalid claims with synthetic keys to exercise rejection even when signatures verify.

## Remaining risks

A quote records selected measurements at a point in time. A memory-only compromise, a vulnerable approved kernel or a malicious component outside the measured path can leave those values unchanged. A compromised OS may abuse a live key while the measured state is approved. TPM quotes do not independently establish that an application result is truthful. The design continues to rely on independent witness administration, trusted reference selection, a protected broker and a maximum of one dishonest witness domain. A host can always cause loss of availability. Do not pool service credentials or treat local diagnostics as authorization.

Physical manufacturer-chain validation, independent provisioning, production IMA appraisal, firmware event ordering, PCR stability, measured upgrades, real hardware timing and wear, power interruption and multi-host failure domains remain acceptance gates. The lab has no production credentials and makes no firmware changes. Physical TPM access was restricted. The local machine did not meet this boot profile.

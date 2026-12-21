# IL-G18 witness transport

Each trusted broker connector starts one duplex byte stream to one guest using stdin and stdout. Carry one TLS 1.3 session with ALPN intentlock-g18, no resumption or early application data. The guest generates its own one-use server certificate. TLS authenticates the session only after the broker verifies the hardware binding. The untrusted transport may relay, delay, reorder or drop bytes. Never terminate TLS in a sidecar.

Frames use an unsigned four-byte big-endian length followed by exactly that many bytes. Reject zero and over-limit lengths, malformed canonical Go JSON, unknown roles or any failure. Close on error without sending diagnostics. Open one new connection per operation. No automatic downgrade or transparent retry.

1. The broker sends only a fresh 32-byte nonce. Derive 64 bytes with TLS exporter label EXPORTER-IntentLock-G18 and the nonce as context.
2. The guest sends exactly one raw SNP report. REPORT_DATA is SHA-512 of canonical Go JSON array ["IntentLock/G18/guest/v1", lowercase hex exporter, Council digest, witness public key]. The guest chooses its own pinned identity. It accepts no caller-provided report data.
3. Only after hardware and policy verification, send one encrypted canonical packet containing Key (lowercase hex Ed25519 role key), Payload (base64 bytes) and Signature (base64). Sign the G18 caller domain over exporter, Council digest, witness identity and payload digest. The measured guest maps the verified key to one fixed role. No argument forwarded by the relay determines the operation.
4. Return one encrypted result frame containing byte 1 followed by the G17-style role result in the G18 namespace. Live votes must also satisfy TPM signature and quote verification. A disconnected writer may already have committed. Reconcile the identical operation before resubmission.

Limit payload and result to 1 MiB each, packet to 2 MiB, and broker exchange to ten seconds. Maintenance traffic uses the same contract. Defend against traffic analysis at the deployment layer. Message sizes and timing remain visible.

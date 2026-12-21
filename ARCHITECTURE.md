# IntentLock architecture

## Workspace inspection and agent integration

The evaluator receives a verified selection and a bounded review plan from a trusted supervisor. A verified digest establishes the selected bytes. The bytes and the evaluator's conclusions are still untrusted. The evaluator returns a report after the sandbox is cleaned up. The primary AI model in the README illustration represents a prospective integration.

```mermaid
flowchart LR
    W[Untrusted workspace] --> I[Read-only launcher]
    I --> S[Digest-addressed snapshot]
    S --> C[Verify snapshot and selection]
    U[Trusted supervisor] -->|Pins and review plan| C
    subgraph B[Disposable sandbox with no network]
        E[Temporary evaluator]
    end
    C -->|Sealed snapshot selection| E
    E -->|Advisory report| U
    V[Signed instruction vault] -->|Revision verified against a separately held receipt| U
    U -->|Explicitly permitted HTTPS rule| F[Egress broker]
    F --> H[Pinned HTTPS endpoint]
    F -->|Response treated as untrusted| U
```

The egress broker mediates its own fetches. An agent deployment needs a supervisor that controls its tool and network paths. Vault retention comes from the chosen backend and its administration. The local vault is a development and recovery fixture. [Snapshots](SNAPSHOTS.md) · [Sandbox](SANDBOX.md) · [Evaluator](EVALUATION.md) · [Egress](FIREWALL.md) · [Multi-cloud vault](MULTICLOUD.md)

## Confidential witness and verifier

The Azure path connects the measured guest to a pinned provisioner on a private subnet. An independent reviewer signs a short-lived plan for an exact manifest, enrollment and bundle. The release exchange below requires a fresh TLS-bound quote and reports. Captured Azure hardware evidence has been verified and tested for replay refusal. Live release into the exact measured appliance and clone and rollback resistance remain hardware acceptance gates.

```mermaid
sequenceDiagram
    participant R as Independent reviewer
    participant P as Provisioner
    participant G as Measured guest
    participant T as OpenHCL and protected vTPM
    R->>P: Signed release plan
    G->>P: Private TLS connection with pinned identity
    P->>G: Release plan and fresh challenge
    G->>T: Request TLS-bound hardware evidence
    T-->>G: SNP reports and TPM quote
    G->>P: Hardware evidence
    alt Enrollment and fresh evidence verify
        Note over P: Check bundle digest and consume approval
        P->>G: Approved credential bundle
        Note over G: Seal credentials and bind witness TPM policy
        G-->>P: Staging acknowledgement
    else Verification fails
        Note over P: Bundle stays unread
    end
```

See the [release protocol](appliance/azure-evidence/provision/PROTOCOL.md) and [cloud hardware acceptance](appliance/CLOUD-ACCEPTANCE.md).

## Scope file

Use umask 077. Keep the absolute policy file and detached signatures regular, owner-only, single-link files. Use separate owner-only store and audit directories. Symlinked policy paths are rejected. The launcher must obtain the exact file SHA-256 from trusted configuration outside the assessed content. Never accept the pin or policy location from the caller.

Write the following JSON keys in this order on one line, without spaces between fields, optionally ending in one newline. Use Go encoding/json canonical escaping. Replace every placeholder. Times are integer Unix seconds. The sample times are intentionally inactive.

```json
{"tenant":"team","tool":"notes","release":"r1","snapshot":"SNAPSHOT_HEX","description":"docs/description.txt","store":"/srv/intentlock/store","audit":"/srv/intentlock/audit","publisher":"PUBLISHER_HEX","reviewer":"REVIEWER_HEX","issued":0,"expires":0,"reuse":false}
```

Identifiers start with an ASCII letter or digit and contain at most 96 ASCII letters, digits, dots, underscores or hyphens. Keys are distinct raw Ed25519 public keys in lowercase hex. The snapshot is the lowercase SHA-256 of the complete IntentLock archive. The description is the exact relative path, not a directory. The validity window is at most 24 hours. Default operational guidance is reuse false. Enable reuse only after verifying the review process, then issue a new pinned policy and collect signatures against that exact file.

## Attestations

Keep each role independent of the history signer. The publisher reconciles the complete release with the pinned policy and snapshot. The reviewer independently assesses a suspected false positive against the exact evidence digest returned by the first review. Never sign automatically based on model output. Produce the respective statement bytes for detached Ed25519 signing with independent tooling.

```bash
printf 'IntentLock/G4/publisher/v1\n%s\n' "$policy_sha256"
printf 'IntentLock/G4/reviewer/description-false-positive/v1\n%s\n%s\n' "$policy_sha256" "$evidence_sha256"
```

Store raw 64-byte signatures at `$policy.publisher.sig` and `$policy.reviewer.sig`. Review as described in README.md. Missing publisher verification forces manual review. A reviewer signature can only support duplicate review treatment under the existing scope and trial checks. Preserve the raw risk signal. To revoke the scope, remove its trusted pin and create `$policy.stop`.

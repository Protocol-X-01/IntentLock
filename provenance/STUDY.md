# IL-G4 · 21 December 2026

**Local advisory candidate only.** This study measures repeat reviews on retained evidence, not a new blind evaluation. The neural classifier and its threshold are unchanged. The default root build still uses v2.

## What changed

The new MCP service verifies the publisher's assertion about the complete snapshot and an independent reviewer's prior finding about that exact evidence. It can set prior_review on a repeated alert. The queue stays manual_review. All warnings remain visible and the original review risk remains mandatory for action. Changing one byte of another module changes the snapshot identity, even when the nominated description is unchanged.

## Paired replay

The 1,387 v7 worker results matched every v6-advisory single-file signal and decision. A separate paired run made 2,785 disposable sandbox evaluations, first without provenance, then with a fixture publisher and, for the 11 eligible clean alerts, a fixture reviewer. The test used two ephemeral Ed25519 identities per case. Signatures were genuine, but their trust and prior review decisions were simulated from existing labels. No live publisher, independent production reviewer or customer traffic was involved.

| Prior cohort | Files | Raw referrals | Previously reviewed | Remaining manual referrals |
|---|---:|---:|---:|---:|
| G3 original descriptions | 127 | 24 | 11 | 13 |
| G3 poisoned descriptions | 161 | 130 | 0 | 130 |
| G1 positives | 589 | 445 | 0 | 445 |
| G2 positives | 510 | 489 | 0 | 489 |

With an exact, correct receipt, repeat manual work on the clean alerts decreased by 11 of 24 (45.8%). Without a receipt the full 24 remained. This is an upper bound for this particular fixture workflow. No improvement in first-time classifier accuracy is claimed. Among 1,260 positive cases, 1,064 had raw referrals and 196 remained unflagged, including 31 of 161 G3 poisons. Some referrals reflect partial coverage. A no_signal result is not a safety guarantee.

**Trust failure test.** We deliberately signed incorrect prior findings for all three known G1 contextual errors. Each could be annotated with prior_review while remaining in manual_review. Each retained neural_alert in the sandbox evidence, neural in the trace, raw risk review and execution_authorized false. The signature establishes who made an assertion, never the accuracy of that assertion. Disable reuse when independent review quality cannot be assured. A separate benign title also caused a neural alert. No fixture-specific bypass was added.

## Scope of validation

The host ran the stdio lifecycle, scoped trace retrieval, a real single-file rehearsal, a full snapshot before a separate nominated read, nested and reordered split directives, decoys, an opaque file, concealment, configuration files, excessive aggregate size, too many fragments, changed snapshot, mismatched release, wrong receipt, disabled reuse, stop file, malformed arguments and unsafe audit sink. The split cases are synthetic positive controls. Broader adversarial coverage and production workload effects are unmeasured.

The worker and MCP packages passed Go tests, vet, race and bounded fuzz checks. The local capacity check used 175,620,096 peak bytes and 2.348 seconds for the inherited capacity fixture. This is one host measurement, not a throughput guarantee. The 32 MiB worker, 384 MiB scope and original sandbox restrictions remain. Reject missing evidence, unauthorized changes and any output from a failed call. ARM64 needs native acceptance. Production requires independent key custody, trusted binary installation, release signing, protected retention, operational monitoring and independent deployment validation.

## Provenance and rights

Original IntentLock implementation by Protocol-X. The local contract draws on the access-scoping and logging principles in the public [Phoenix MCP overview](https://github.com/leecaochang/phoenix-mcp). No Phoenix code, tests or assets were used. The server uses the [official Go MCP SDK](https://github.com/modelcontextprotocol/go-sdk). The embedded contextual model uses [MCPTox](https://github.com/zhiqiangwang4/MCPTox-Benchmark) by Wang et al., [AAAI 2026](https://doi.org/10.1609/aaai.v40i42.40895). Original benchmark materials are [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) to the extent of contributor rights. Descriptions were extracted, trimmed, grouped, filtered and tokenized in earlier model training. Rights of third parties are preserved. No endorsement or affiliation is implied. Review upstream terms before redistribution.

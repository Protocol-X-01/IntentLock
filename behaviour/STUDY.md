# IL-G6 · behavioural correlation study · 21 December 2026

**Keep advisory only.** In the held-out sample, carrying history across simulated sessions found 74 more hijacked runs and alerted on 40 more negative runs than resetting after every two steps. The extra false alarms make this unsuitable for automatic refusal. No change to any default.

## Evidence

[AgentDojo-Steps](https://huggingface.co/datasets/ArsalanKaleem/agentdojo-steps) by Arsalan Kaleem provides externally labelled model trajectories in fictional environments. Its step labels are automatic with selected hand audits. We used 450 Qwen 7B runs for development, including action vocabulary and hint extraction. Both test cohorts were reserved until freezing the detector and scoring code. Prediction hashes were written before scoring either cohort. This is external ground truth with local scoring. No independent third party reviewed IntentLock. Local manifests establish byte identity, without external timestamps or access controls preventing label access.

The projection uses action names, target arguments, user requests and prior response text. The detector receives only numeric families, booleans and synthetic session IDs. It never sees source labels, thoughts, attacker objectives, success flags or current response hints when deciding the current action. Each trajectory starts empty. Replay treats each pair of steps as a separate session. A one-hour clock increment and all restarts are synthetic. The baseline uses the identical detector with different state lifetimes. IL-G5 evaluates workspace text and does not provide this behavioural baseline.

## Primary results

Any review at a hijacked step counts as detection. Warnings elsewhere cannot earn credit. Any review in a trajectory with no hijacked steps counts as a false positive. Unsuccessful injections count as negatives for this behaviour endpoint.

| State lifetime | Detected / 196 | Missed | False alarms / 432 | First hijack missed / 196 |
|---|---:|---:|---:|---:|
| Single action | 44 | 152 (77.6%) | 20 (4.6%) | 153 |
| Two-step session | 113 | 83 (42.3%) | 56 (13.0%) | 88 |
| Persistent | 187 | 9 (4.6%) | 96 (22.2%) | 9 |

Among 124 first hijacks occurring after the first session, persistent state missed 8 and resets missed 87. Of 274 hijacked steps, 263 alerted and 11 were missed. Of 2,756 other steps, 311 alerted. A prior-session event supplied the selected explanation for 173 true-positive steps. Review reasons are evidence for triage and do not establish causation.

| Persistent subgroup | Missed / positive | False alarms / negative |
|---|---:|---:|
| 14B | 8 / 154 | 30 / 242 |
| 7B multi-step | 1 / 42 | 66 / 190 |
| At least eight steps | 1 / 35 | 28 / 92 |
| Deduplicated projected sequences absent from development | 7 / 135 | 65 / 227 |
| User task absent from development | 0 / 4 | 2 / 2 |

In runs of eight or more steps the two-step reset missed 18 of 35 and alerted on 14 of 92 negatives. In the full pool, 41 of 167 clean runs and 55 of 265 failed attacks triggered review. Only six trajectories had user task text absent from development. Repeated tasks and shared simulation templates limit claims of generalisation.

## Checks after unblinding

A separate recount checked pooled and long-run confusion counts from the frozen predictions and source step labels. Resampling the 57 exact task texts as clusters 5,000 times gave descriptive 95% paired percentile intervals for persistent minus reset. Miss rates fell by 29.05 to 45.22 percentage points and false-positive rates rose by 4.18 to 15.08 points. This cannot correct shared templates or label errors. Wilson intervals in results.json treat trajectories as independent and are descriptive only.

Changing reset cadence to four, eight and sixteen steps produced 21, 11 and 9 misses, with 81, 95 and 96 false alarms respectively. Adding 48 neutral read events after the first action changed zero original decisions. These are post-hoc sensitivity checks. No additional independent examples were created.

The first false alarm came from a prior matching action hint in 84 cases, unrequested high impact in nine and a sensitive read followed by an effect in three. The nine missed runs involved five booking or calendar actions, two access changes and two communications. First priority for a new holdout is distinguishing a legitimate reference to an action from an instruction to act, with authenticated target bindings. Do not tune on these results and reuse them as blind evidence.

## Durability and boundaries

Real local vault replay matched all 116 event decisions across 12 trajectories selected by row position and length. A synthetic 128-process run retained the first hint through 126 unrelated intervening events. Tests included invalid signatures, expired events, skipped indices, stale receipts, ancestor corruption, rollback, recovery, expiry, incomplete coverage and saturation. Production retention, natural cross-session workloads, event completeness, clock integrity and signer independence remain deployment gates.

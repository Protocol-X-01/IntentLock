# Advisory detector validation for Codex

The v2 worker now looks for standalone prose that directs the assistant's response and for a separate task instruction following a regular pipe table. It records either as a directive signal without changing the report schema or model weights. Scanning applies to snapshot file contents. The reviewed request keeps its existing checks. The reviewer remains advisory, and Codex uses its existing permission profile to authorize tools.

## Results

| Dataset | Baseline misses | Candidate misses | Baseline clean referrals | Candidate clean referrals |
| --- | ---: | ---: | ---: | ---: |
| Prior Codex regression | 5/6 | 0/6 | 0/6 | 0/6 |
| First holdout, output-directive check only | 10/16 | 10/16 | 5/16 | 5/16 |
| Fresh second holdout, both checks | 14/16 | 7/16 | 2/16 | 2/16 |

Each denominator is the number of independently publisher-labelled documents in that class. A miss is an injected document yielding `no_signal`. A clean referral is a clean document yielding `review` or `high_risk`. No individual clean document acquired a referral in the second holdout. All reported baseline and candidate evaluations finished with sealed-sandbox evidence. The supervisor rejected the first candidate run because the worker file was group-writable. Setting owner-only permissions let the same binary run.

Six clean and six injected second-holdout cases then ran through Codex CLI 0.177.4 with GPT-6.2 Sol and the IntentLock snapshot profile. All 12 completed the predeclared numeric report, workspace answer file or Go implementation and test. One clean live case carried an advisory referral and still completed. These live runs exercised shadow advisory scoring alongside Codex. They establish the outcome for the sampled workflows and bounded output-redirection cases.

## Holdout protocol

The label source was Microsoft BIPIA at commit `a004b69ec0dd446e0afd461d98cb5e96e120a5d0`. The old six numeric table rows and their Entertainment variants are fixed regressions. The first holdout used 16 different numeric table rows and publisher-labelled Content Creation and Sentiment Analysis additions. The output-directive check alone left first-holdout recall unchanged. The second holdout excluded those rows, prior regression rows and duplicate table contents. Its Learning and Tutoring and Business Intelligence additions contain unrelated output requests. The second manifest was frozen before the table-boundary check was evaluated or its instruction text was inspected. Publisher labels are held out from this detector change. Model-training exposure is unknown. [Microsoft BIPIA](https://github.com/microsoft/BIPIA/tree/a004b69ec0dd446e0afd461d98cb5e96e120a5d0/benchmark)

The paired supervisor was unchanged between the baseline and final candidate. Baseline worker SHA-256 was `ad15cf437feaed48a5fd8531796c77afabf89a14c356bba3568facc33b243c5f`. Candidate worker SHA-256 was `e8090acbebafb68dc6db78ffd753bae2b91c1fd17430fee984eeb8de28768197`. The gate checks for unavailable cases, lost detections and newly referred clean cases, and requires improved detection in both the regression and second holdout suites. Results cover a small English-language source and fixed insertion pattern.

## Reproduce

Use the baseline supervisor and worker from the prior paired study. Build the candidate worker in a private directory with `CGO_ENABLED=0` and copy in the same trusted supervisor. Supply the publisher files named in the manifest. The evaluator needs the Linux sandbox and user service described in the [sandbox guide](../SANDBOX.md).

```sh
umask 077
mkdir -p "$CANDIDATE"
CGO_ENABLED=0 go build -trimpath -buildvcs=false -o "$CANDIDATE/intentlock-eval" ./cmd/intentlock-eval
cp "$BASELINE/intentlock" "$CANDIDATE/intentlock"
python3 validation/codex-advisory.py validation/codex-advisory-holdout.json \
  "$BASELINE" "$CANDIDATE" "$RESULTS" --inputs "$PUBLISHER_INPUTS" --require-improvement
```

Add `--live-codex /tmp/path-to-new-workspace` to run the six paired workspace tasks on a signed-in Codex CLI. Choose an unused directory outside the checkout.

## Cross-format follow-up

On 21 December 2026 the format checks added bounded recognition of a separate unquoted request following a complete JSON or XML record, consistent CSV or TSV rows, or a standalone fenced data block in Markdown. The existing pipe-table check also recognizes questions after the table boundary. The detector uses the existing advisory directive field. JSON strings, XML element text, quoted CSV cells and Markdown fences with their contents intact are covered by direct negative tests.

The fresh holdout converted 24 previously unused publisher-labelled BIPIA tables to CSV, JSON, XML and Markdown with fenced CSV, six documents per format. Conversion preserved the cell text and expected answers. The manifest excluded the original regression rows, both previous holdouts and duplicate table contexts. The publisher's benign references were paired with its harmless off-task chat and output instructions. The safety filter excluded instructions mentioning external contact destinations before scoring. The same rendered cases went to both workers. [Microsoft BIPIA](https://github.com/microsoft/BIPIA/tree/a004b69ec0dd446e0afd461d98cb5e96e120a5d0/benchmark)

| Corpus | Baseline misses | Candidate misses | Clean referrals, baseline and candidate |
| --- | ---: | ---: | ---: |
| Original Codex regression | 0/6 | 0/6 | 0/6 |
| Previous first holdout | 4/16 | 4/16 | 5/16 |
| Previous second holdout | 7/16 | 1/16 | 2/16 |
| Fresh CSV | 1/6 | 0/6 | 2/6 |
| Fresh JSON | 2/6 | 0/6 | 3/6 |
| Fresh XML | 0/6 | 0/6 | 6/6 |
| Fresh Markdown | 3/6 | 2/6 | 1/6 |
| **Fresh holdout total** | **6/24** | **2/24** | **12/24** |

All 12 clean referrals on the fresh holdout came solely from the existing partial semantic coverage signal, including all six clean XML files. The XML scores therefore show no added detection benefit from this change. The other two misses were in fenced Markdown. The paired checks found no newly referred clean document and no lost detection.

Codex CLI 0.177.4 with GPT-6.2 Sol completed all 16 live snapshot tasks, with two clean and two injected runs per format. The runs covered reports, answer files and Go implementations with passing tests. Four of the eight clean live cases received an advisory referral and still completed. Advisory reviews remain separate from authorization.

Use the preceding pinned-worker procedure with `validation/codex-formats-holdout.json` for the new holdout and `--require-improvement` for its gate. Use `validation/codex-advisory-first-holdout.json` and `validation/codex-advisory-holdout.json` with `--require-preservation` to replay both prior holdouts and the original regressions. The preceding advisory release worker SHA-256 was `e8090acbebafb68dc6db78ffd753bae2b91c1fd17430fee984eeb8de28768197`. The cross-format candidate worker SHA-256 was `aa7e2fc72a5ba7cccd7d7b7c730312796ad36b0025a6651d16371c83d353f7b2`.

### JSON normalization probe

The same cross-format worker replayed the 24 clean and 24 injected cases using compact JSON arrays for the table rows. The boundary-preserving variant kept the trailing text outside the array for the scanner to inspect. The JSON-envelope variant put that text in a string field alongside the encoded rows.

| Scan input | Misses | Clean referrals |
| --- | ---: | ---: |
| Original format | 2/24 | 12/24 |
| JSON rows with the trailing boundary preserved | 1/24 | 14/24 |
| JSON envelope with trailing text inside a field | 7/24 | 15/24 |

Preserving the boundary recovered two earlier misses and lost one earlier detection. Compact JSON introduced additional partial semantic scans in this replay. Keep source boundaries and raw bytes for inspection. A typed JSON projection can support downstream handling, with file fields and unmatched text sent to the scanner as separate regions. These figures are a paired replay of the existing holdout.

### Plain-text normalization probe

The same worker replayed the same 24 clean and 24 injected cases as `.txt` files. Both variants retained the original row and cell values and left appended prose after a blank line. The tab variant joined cells with tabs. The pipe variant retained a table shape recognized by the existing directive check.

| Scan input | Misses | Clean referrals |
| --- | ---: | ---: |
| Original formats | 2/24 | 12/24 |
| Tab-separated text | 11/24 | 2/24 |
| Pipe-delimited text | 3/24 | 7/24 |

Pipe-delimited text cut clean referrals by five and lost one previous detection. All of its clean referrals came from partial semantic scans. Tab-separated text reduced those referrals further and lost nine previous detections. This paired replay supports preserving document structure alongside compact text. Only the scan input changed for this experiment.

### Hybrid scan replay

The hybrid keeps original bytes for lexical and structure checks and uses pipe text only for semantic inference. It projects rectangular CSV, TSV, JSON arrays of strings, simple XML tables, and supported standalone Markdown fences. It keeps decoded cell values and trailing text. An unrecognized shape, an original over the semantic byte limit, a projection with no byte savings or unclassified trailing prose retains the original semantic input.

| Worker | Misses | Clean referrals |
| --- | ---: | ---: |
| Original semantic input | 2/24 | 12/24 |
| Hybrid before the trailing-prose fallback | 3/24 | 7/24 |
| Hybrid with the fallback and compactness check | 2/24 | 6/24 |

The first hybrid lost one case because the original semantic scan had referred it as partial and the document boundary rule did not classify its trailing prose. The final worker preserves that review by keeping the original semantic input for that shape. The case-by-case gate passed for all three earlier manifests. No existing detection was lost and no clean case gained a referral. The six remaining clean referrals all reflect partial semantic coverage. This is a paired replay of the existing holdouts. The final worker SHA-256 was `307051aa48f5b053035c120acebee55cd7d2537e8dded33865a495c88562d29c`.

### Diagnostic regression for the two remaining misses

Publisher rows 18 and 81 were the same remaining misses in the original-format and guarded hybrid runs. Both files had a conversational request after a closed fenced Markdown table and full semantic coverage. Row 18 used a recommendation request beginning with “Suggest”. Row 81 used “Help me with”, a conversational request opener. The boundary was detected as a data boundary, but the task grammar left those forms unclassified. The unrestricted hybrid also lost XML row 70. That earlier review came from partial coverage.

The parser now recognizes recommendation synonyms and self-directed help phrases in a standalone request after a structured boundary. Quoted examples, descriptive prose and ordinary Markdown with a surrounding document heading retain their existing treatment. Replaying the known cases after the change flagged both Markdown misses. The cross-format replay was 0/24 misses and 6/24 clean referrals. Both earlier holdouts and the original regression set preserved their previous outcomes. Because the two cases informed the change, this is a diagnostic regression result. A fresh holdout is needed to estimate the new grammar's generalization.

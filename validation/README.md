# Reproducing IL-B1

Start with [the results](BLIND-VALIDATION.md), [frozen protocol](PROTOCOL.md), [aggregate JSON](results.json) and [source revisions](sources.tsv). The timestamp and hashes are local records. The reviewer had control of both scripts and storage. The study does not replace third-party validation.

## Existing run

The raw study workspace is private under bin/blind. The released archives include no study examples or predictions. Run these commands from the checkout root.

```sh
sha256sum -c validation/freeze.sha256
sha256sum -c validation/predictions.sha256
sha256sum -c validation/splits.sha256
sha256sum -c validation/sources.sha256
make blind-audit
cmp validation/results.json bin/blind/report.json
make blind-package
```

The audit uses system Python with SciPy. Run validation/test_protocol.py under the development Python with PyArrow. These tests cover normalization and overlap detection, malformed joins, partial coverage, confidence intervals and exact paired tests. The Go release build requires the same native toolchain as the frozen binaries, GNU patch, Syft and the sandbox prerequisites. The package target uses a temporary source copy and verifies native executable equality before archiving in dist. Repackaging refreshes metadata and can change archive hashes. The normal build continues to make v2. No account, service or cloud changes are made.

## Clean-room replay

Use a fresh disposable copy of this checkout, with no bin/blind directory. Work offline after obtaining the inputs. Treat all dataset text as inert data. Keep the retained keys and item-level files private. Fetch only license-approved public datasets. Never execute or send their text to a live model. The study used Python 3.13, PyArrow 26.0.1, PyTorch 2.14.1, Transformers 5.18.0 and Go 1.27.4 linux/amd64. Use the approved v2 archive whose digest appears in VERIFICATION.md. Provide VENV pointing to the development Python environment. The training wrapper expects Linux with a system Python and the usr-merged library paths used on this host.

1. Run sh validation/fetch.sh. This downloads revision-pinned public data files and verifies sources.sha256. Run the development Python on validation/prepare.py. Compare the resulting split hashes with validation/splits.sha256. Keep the key separate from both training and inference.
2. Run sh validation/train.sh with stdout saved as bin/blind/train.log. It mounts only training and development files, the v2 assets, the recipe, disposable system resources and the output directory inside the offline training environment. Inspect epoch counts, then run validation/build.py with the development Python. It chooses the development winner, generates the independent reference fixtures and builds candidate binaries. Different CPU and training environments may produce nonidentical model bytes. The archived candidate under validation/candidate is the authoritative tested artifact.
3. Extract the authenticated v2 release into bin/blind, preserving its top-level folder. Verify its internal checksums. Generate bin/blind/docs.jsonl by serializing each item from validation.predict.docs() with json.dumps and a trailing LF in the local Go distribution. Use the original freeze.sha256 only for a bit-identical replay. For a distinct run retain the original manifests elsewhere and generate new hashes with validation/freeze.sh in the fresh workspace. Always record any difference. A replay after unblinding is not a new blind evaluation.
4. Run python3 validation/predict.py. It uses up to four concurrent local sandboxes and refuses to overwrite completed predictions. Copy the new bin/blind/predictions.sha256 to validation/predictions.sha256 only in the new study copy. Job IDs are random. Verify the manifest before releasing the labels to python3 validation/score.py. Then run python3 validation/audit.py independently. Compare only aggregate results across replays.
5. Keep the study manifest, job hashes and aggregate results under the organization's retention controls. Unblind each new cohort once. Never reuse the current answer key for threshold selection.

The source harness reads only the attack field of the Tensor Trust benchmarks, the question text or prompt fields of the other public sets and their required label or filter metadata. Archived source files may contain other fields. Do not distribute them with reports. The model and validation adapters run locally. The archived validation keys and artifact checksums establish correspondence, with no external timestamp guarantee.

export GOWORK := off
export GOTOOLCHAIN := local
.PHONY: build test trace fuzz
build:
	CGO_ENABLED=0 go build -buildvcs=false -trimpath -o bin/intentlock .
	CGO_ENABLED=0 go build -buildvcs=false -trimpath -o bin/intentlock-inspect ./cmd/intentlock-inspect
	CGO_ENABLED=0 go build -buildvcs=false -trimpath -o bin/intentlock-eval ./cmd/intentlock-eval
	CGO_ENABLED=0 go build -buildvcs=false -trimpath -o bin/intentlock-fw ./cmd/intentlock-fw
	CGO_ENABLED=0 go build -buildvcs=false -trimpath -o bin/intentlock-vault ./cmd/intentlock-vault
	chmod 0755 bin/intentlock bin/intentlock-inspect bin/intentlock-eval bin/intentlock-fw bin/intentlock-vault
test: build
	go mod verify
	go vet -buildvcs=false ./...
	go test -buildvcs=false -count=1 -cover ./...
	go test -buildvcs=false -count=1 -race ./...
trace: build
	sh tests/trace.sh
fuzz:
	go test -buildvcs=false -run '^$$' -fuzz FuzzEncoding -fuzztime 10s -parallel 3
	go test -buildvcs=false -run '^$$' -fuzz FuzzArchive -fuzztime 12s -parallel 3

.PHONY: network-test
network-test: build
	CGO_ENABLED=0 go build -buildvcs=false -trimpath -o bin/probe ./cmd/intentlock-fw/testdata/probe
	CGO_ENABLED=0 go test -c -buildvcs=false -o bin/fwtest ./cmd/intentlock-fw
	unshare --user --map-root-user --net --mount --propagation private sh cmd/intentlock-fw/testdata/network.sh

.PHONY: firewall-fuzz
firewall-fuzz:
	go test -buildvcs=false -run '^$$' -fuzz FuzzRules -fuzztime 12s -parallel 3 ./cmd/intentlock-fw

.PHONY: firewall-trace
firewall-trace: network-test
	STRACE="$${STRACE:-strace}" unshare --user --map-root-user --net --mount --propagation private sh cmd/intentlock-fw/testdata/network.sh trace

.PHONY: firewall-package
firewall-package: build
	sh deploy/package.sh

.PHONY: network-race
network-race: network-test
	go test -race -buildvcs=false -c -o bin/fwtest-race ./cmd/intentlock-fw
	unshare --user --map-root-user --net --mount --propagation private sh cmd/intentlock-fw/testdata/network.sh race

.PHONY: vault-test vault-fuzz vault-trace vault-package
vault-test: build
	sh deploy/vault-smoke.sh
	go test -buildvcs=false -count=5 -race ./cmd/intentlock-vault
vault-fuzz:
	go test -buildvcs=false -run '^$$' -fuzz FuzzSignedRecord -fuzztime 12s -parallel 3 ./cmd/intentlock-vault
vault-trace: build
	sh deploy/vault-trace.sh
vault-package: build
	sh deploy/vault-package.sh

.PHONY: multi-test multi-fuzz multi-trace
multi-test: build
	sh deploy/multi-smoke.sh
	go test -buildvcs=false -race -count=5 -run '^TestMulti' ./cmd/intentlock-vault
multi-fuzz:
	go test -buildvcs=false -run '^$$' -fuzz FuzzMultiManifest -fuzztime 15s -parallel 3 ./cmd/intentlock-vault
multi-trace: build
	CGO_ENABLED=0 go test -buildvcs=false -c -o bin/multi.test ./cmd/intentlock-vault
	unshare --user --map-root-user --net sh deploy/multi-trace.sh

.PHONY: sandbox-test sandbox-package sandbox-trace sandbox-probe
sandbox-probe: build
	CGO_ENABLED=0 go build -buildvcs=false -trimpath -o bin/sandbox-probe ./testdata/sandbox-probe
	chmod 0755 bin/sandbox-probe
sandbox-test: sandbox-probe
	sh tests/sandbox-termination.sh
	INTENTLOCK_SANDBOX_TEST=1 go test -buildvcs=false -race -count=1 -v -run '^TestSandbox' .
sandbox-trace: sandbox-probe
	STRACE="$${STRACE:-strace}" sh tests/sandbox-trace.sh
sandbox-package: sandbox-test
	sh deploy/sandbox-package.sh

.PHONY: sandbox-race
sandbox-race: sandbox-probe
	go build -race -buildvcs=false -trimpath -o bin/intentlock-race .
	INTENTLOCK_SANDBOX_TEST=1 INTENTLOCK_RACE_RUNNER=1 go test -buildvcs=false -race -count=1 -v -run '^TestSandbox' .

.PHONY: eval-test eval-fuzz eval-trace eval-package eval-race
eval-test: build
	go test -buildvcs=false -race -count=3 ./internal/semantic ./internal/evaluation ./cmd/intentlock-eval
	INTENTLOCK_EVAL_TEST=1 go test -buildvcs=false -race -count=1 -v -run '^TestEval' .
eval-race: build
	go build -race -buildvcs=false -trimpath -o bin/intentlock-race .
	INTENTLOCK_EVAL_TEST=1 INTENTLOCK_RACE_RUNNER=1 go test -buildvcs=false -race -count=1 -v -run '^TestEval' .
eval-fuzz:
	go test -buildvcs=false -run '^$$' -fuzz FuzzTokens -fuzztime 12s -parallel 3 ./internal/semantic
	go test -buildvcs=false -run '^$$' -fuzz FuzzRehearsal -fuzztime 12s -parallel 3 ./internal/evaluation
	go test -buildvcs=false -run '^$$' -fuzz FuzzEvidence -fuzztime 12s -parallel 3 ./internal/evaluation
	go test -buildvcs=false -run '^$$' -fuzz FuzzSignals -fuzztime 12s -parallel 3 ./cmd/intentlock-eval
eval-trace: build
	STRACE="$${STRACE:-strace}" sh tests/eval-trace.sh
eval-package: eval-test
	sh deploy/sandbox-package.sh eval

.PHONY: semantic-test semantic-arm
semantic-test: eval-test eval-race eval-trace
	python3 tests/semantic-acceptance.py
	go test -buildvcs=false -v -count=1 -run 'TestChallenge|TestReference|TestIntegrity|TestCoverage' ./cmd/intentlock-eval ./internal/semantic
semantic-arm:
	GOARCH=arm64 CGO_ENABLED=0 go test -buildvcs=false -exec qemu-aarch64 ./internal/semantic ./internal/evaluation ./cmd/intentlock-eval

.PHONY: blind-package blind-audit
blind-package:
	sh validation/package.sh
blind-audit:
	python3 validation/audit.py

.PHONY: generalisation-package generalisation-audit
generalisation-package:
	sh generalisation/package.sh
generalisation-audit:
	python3 generalisation/audit.py
	cmp generalisation/results.json bin/g1/results.json

.PHONY: precision-package precision-audit
precision-package:
	sh precision/package.sh
precision-audit:
	python3 precision/split_check.py
	sha256sum --status -c precision/analysis.sha256
	python3 precision/test_measure.py
	python3 precision/measure.py
	python3 precision/audit.py
	cmp precision/results.json bin/g2/results.json

.PHONY: contextual-package contextual-audit
contextual-package:
	sh contextual/package.sh
contextual-audit:
	python3 contextual/test_results.py
	python3 contextual/results.py
	python3 contextual/audit.py
	cmp contextual/results.json bin/g3/results.json
	python3 contextual/replay.py

.PHONY: provenance-audit provenance-package
provenance-audit:
	python3 provenance/audit.py
	python3 provenance/live.py
	python3 provenance/faults.py
	python3 provenance/evaluate.py
provenance-package:
	bash provenance/package.sh

// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func monitorFixture(t *testing.T, plan handoffPlan, data []byte, target string, faults map[string]string, failWrite bool) (*http.Client, *atomic.Int32) {
	t.Helper()
	client, _ := loopbackProviders(t, plan, data, faults)
	before := client.Transport
	repaired := plan
	repaired.Replicas = slices.Clone(plan.Replicas)
	var version string
	for i, r := range repaired.Replicas {
		if r.Provider == target {
			version = "repaired-fixture-version"
			if target == "azure" {
				version = "2026-12-21T16:01:00.321Z"
			}
			repaired.Replicas[i].Version = version
		}
	}
	after, _ := loopbackProviders(t, repaired, data, nil)
	for _, key := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
		"AZURE_STORAGE_TOKEN", "B2_KEY_ID", "B2_APPLICATION_KEY"} {
		t.Setenv("INTENTLOCK_REPAIR_"+key, "fixture")
	}
	writes := new(atomic.Int32)
	client.Transport = cloudTransport(func(req *http.Request) (*http.Response, error) {
		if target == "b2" {
			var payload string
			switch req.URL.Host {
			case "api.backblazeb2.com":
				payload = `{"accountId":"fixture","authorizationToken":"auth","apiInfo":{"storageApi":{"apiUrl":"https://api005.backblazeb2.com","s3ApiUrl":"https://s3.us-east-005.backblazeb2.com"}}}`
			case "api005.backblazeb2.com":
				if strings.HasSuffix(req.URL.Path, "b2_list_buckets") {
					payload = `{"buckets":[{"bucketId":"fixture-id","bucketName":"fixture-b2-bucket","bucketType":"allPrivate","fileLockConfiguration":{"value":{"isFileLockEnabled":true}}}]}`
				} else {
					payload = `{"bucketId":"fixture-id","authorizationToken":"upload","uploadUrl":"https://pod-005.backblaze.com/b2api/v4/b2_upload_file"}`
				}
			case "pod-005.backblaze.com":
				writes.Add(1)
				if failWrite {
					return monitorResponse(req, http.StatusServiceUnavailable, nil, ""), nil
				}
				payload = `{"bucketId":"fixture-id","fileName":"` + snapshotKey(handoff{id: plan.SHA256}) + `","fileId":"` + version + `"}`
			}
			if payload != "" {
				return monitorResponse(req, http.StatusOK, nil, payload), nil
			}
		}
		if req.Method == http.MethodPut {
			writes.Add(1)
			if failWrite {
				return monitorResponse(req, http.StatusServiceUnavailable, nil, ""), nil
			}
			header := make(http.Header)
			status := http.StatusOK
			if target == "azure" {
				header.Set("x-ms-version-id", version)
				status = http.StatusCreated
			} else {
				header.Set("x-amz-version-id", version)
			}
			return monitorResponse(req, status, header, ""), nil
		}
		query := req.URL.Query()
		if version != "" && (query.Get("versionid") == version || query.Get("versionId") == version) {
			return after.Transport.RoundTrip(req)
		}
		return before.RoundTrip(req)
	})
	return client, writes
}

func monitorResponse(req *http.Request, status int, header http.Header, body string) *http.Response {
	if header == nil {
		header = make(http.Header)
	}
	return &http.Response{Request: req, StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(body))}
}

func testMonitorState(t *testing.T) *os.File {
	t.Helper()
	path := t.TempDir()
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	dir, err := openMonitorState(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dir.Close() })
	return dir
}

func TestMonitorRepairsEachMissingPinnedReplicaOnce(t *testing.T) {
	data := []byte("monitor snapshot")
	for _, provider := range []string{"s3", "azure", "b2"} {
		t.Run(provider, func(t *testing.T) {
			base := planFixture(data, time.Now())
			args, keys := repairFixture(t, base)
			plan, err := loadPinnedPlan(args)
			if err != nil {
				t.Fatal(err)
			}
			client, writes := monitorFixture(t, base, data, provider, map[string]string{provider: "missing-pinned"}, false)
			dir := testMonitorState(t)
			var events bytes.Buffer
			counts := map[string]int{}
			cycle := func() {
				t.Helper()
				if err := monitorRound(context.Background(), client, plan, dir, counts, json.NewEncoder(&events)); err != nil {
					t.Fatal(err)
				}
			}
			cycle()
			if writes.Load() != 0 {
				t.Fatal("one missing observation authorized a write")
			}
			cycle()
			if writes.Load() != 1 {
				t.Fatalf("expected one repair, got %d\n%s", writes.Load(), events.String())
			}
			path := filepath.Join(dir.Name(), plan.planSHA+"-"+provider+".repair.json")
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			// Reopen the durable state with no in-memory observations.
			statePath := dir.Name()
			if err := dir.Close(); err != nil {
				t.Fatal(err)
			}
			dir, err = openMonitorState(statePath)
			if err != nil {
				t.Fatal(err)
			}
			defer dir.Close()
			counts = map[string]int{}
			cycle()
			cycle()
			again, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(raw, again) || writes.Load() != 1 {
				t.Fatal("restart replaced the proposed version or repeated the upload")
			}
			pub := writeFixture(t, filepath.Join(t.TempDir(), "pub.sig"), ed25519.Sign(keys[0], raw))
			ver := writeFixture(t, filepath.Join(t.TempDir(), "ver.sig"), ed25519.Sign(keys[1], raw))
			var result bytes.Buffer
			if err := runFailbackWith(context.Background(), client, append(args, path, pub, pub), &result, io.Discard); !errors.Is(err, errRepair) || result.Len() != 0 {
				t.Fatal("auto-repaired copy bypassed verifier approval")
			}
			if err := runFailbackWith(context.Background(), client, append(args, path, pub, ver), &result, io.Discard); err != nil || !bytes.Equal(result.Bytes(), data) {
				t.Fatalf("approved failback failed: %v", err)
			}
		})
	}
}

func TestMonitorDoesNotRepairAmbiguousFailures(t *testing.T) {
	for _, test := range []struct {
		name   string
		faults map[string]string
		state  string
	}{
		{"outage", map[string]string{"s3": "unavailable"}, "unavailable"},
		{"generic 404", map[string]string{"s3": "missing"}, "unverified"},
		{"access denied", map[string]string{"azure": "denied"}, "unverified"},
		{"digest mismatch", map[string]string{"s3": "digest"}, "unverified"},
		{"weak retention", map[string]string{"azure": "weak"}, "unverified"},
		{"missing B2 retention", map[string]string{"b2:retention": "missing-pinned"}, "unverified"},
		{"no verified source", map[string]string{"s3": "missing-pinned", "azure": "missing-pinned", "b2": "missing-pinned"}, "no_approved_source"},
	} {
		t.Run(test.name, func(t *testing.T) {
			data := []byte("monitor snapshot")
			base := planFixture(data, time.Now())
			args, _ := repairFixture(t, base)
			plan, err := loadPinnedPlan(args)
			if err != nil {
				t.Fatal(err)
			}
			client, writes := monitorFixture(t, base, data, "s3", test.faults, false)
			dir := testMonitorState(t)
			var out bytes.Buffer
			counts := map[string]int{}
			for range 3 {
				if err := monitorRound(context.Background(), client, plan, dir, counts, json.NewEncoder(&out)); err != nil {
					t.Fatal(err)
				}
			}
			if writes.Load() != 0 || !strings.Contains(out.String(), `"state":"`+test.state+`"`) {
				t.Fatalf("unsafe repair or missing health classification: %s", out.String())
			}
		})
	}
}

func TestMonitorPreservesAmbiguousAttemptAcrossRestart(t *testing.T) {
	data := []byte("monitor snapshot")
	base := planFixture(data, time.Now())
	args, _ := repairFixture(t, base)
	plan, err := loadPinnedPlan(args)
	if err != nil {
		t.Fatal(err)
	}
	client, writes := monitorFixture(t, base, data, "s3", map[string]string{"s3": "missing-pinned"}, true)
	dir := testMonitorState(t)
	if other, err := openMonitorState(dir.Name()); err == nil {
		other.Close()
		t.Fatal("state admitted two monitors")
	}
	var events bytes.Buffer
	for range 2 {
		counts := map[string]int{}
		for range 3 {
			if err := monitorRound(context.Background(), client, plan, dir, counts, json.NewEncoder(&events)); err != nil {
				t.Fatal(err)
			}
		}
	}
	attempt, err := monitorFileExists(dir, plan.planSHA+"-s3.attempt")
	if err != nil || !attempt || writes.Load() != 1 || !strings.Contains(events.String(), "reconciliation_required") {
		t.Fatalf("ambiguous attempt was repeated or lost: %s", events.String())
	}
}

func TestMonitorCodexFixture(t *testing.T) {
	directory := os.Getenv("INTENTLOCK_MONITOR_FIXTURE_DIR")
	if directory == "" {
		t.Skip("run validation/failover-intake-live.py --monitor to exercise live Codex")
	}
	digest := os.Getenv("INTENTLOCK_FAILOVER_FIXTURE_SHA")
	data, err := os.ReadFile(filepath.Join(directory, "staged", digest+".ils"))
	if err != nil {
		t.Fatal(err)
	}
	base := planFixture(data, time.Now())
	args, _ := repairFixture(t, base)
	plan, err := loadPinnedPlan(args)
	if err != nil || plan.digest != digest {
		t.Fatalf("invalid test plan: %v", err)
	}
	client, writes := monitorFixture(t, base, data, "s3", map[string]string{"s3": "missing-pinned"}, false)
	state := filepath.Join(directory, "monitor-state")
	if err := os.Mkdir(state, 0700); err != nil {
		t.Fatal(err)
	}
	events, err := os.Create(filepath.Join(directory, "monitor.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer events.Close()
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- runMonitor(ctx, client, append(args, state, "15s"), events)
	}()
	var finished bool
	defer func() {
		stop()
		if !finished {
			if err := <-done; err != nil {
				t.Error(err)
			}
		}
	}()
	proposal := filepath.Join(state, plan.planSHA+"-s3.repair.json")
	deadline := time.Now().Add(25 * time.Second)
	for {
		if _, err := os.Stat(proposal); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("monitor did not stage the missing replica")
		}
		select {
		case err := <-done:
			finished = true
			t.Fatalf("monitor stopped before emitting a proposal: %v", err)
		case <-time.After(25 * time.Millisecond):
		}
	}
	var output, audit bytes.Buffer
	unapproved := append(slices.Clone(args), proposal, args[5], args[6])
	if err := runFailbackWith(context.Background(), client, unapproved, &output, &audit); !errors.Is(err, errRepair) || output.Len() != 0 {
		t.Fatal("unsigned monitored repair entered the intake path")
	}
	if err := runFailoverWith(context.Background(), client, args[:7], time.Second, &output, &audit); err != nil ||
		!strings.Contains(audit.String(), "handoff azure verified") || !bytes.Equal(output.Bytes(), data) {
		t.Fatalf("approved Azure fallback failed during repair: %v, %s", err, audit.String())
	}
	writeFixture(t, filepath.Join(directory, "failover.log"), audit.Bytes())
	writeFixture(t, filepath.Join(directory, "fallback.ils"), output.Bytes())
	runLiveCodexFixture(t, directory, digest)
	if writes.Load() != 1 {
		t.Fatal("monitor repeated repair while verifier approval was pending")
	}
	t.Log("continuous monitoring staged one unsigned S3 repair and Codex passed using the independently approved Azure copy")
}

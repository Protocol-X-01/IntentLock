// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func repairFixture(t *testing.T, plan handoffPlan) ([]string, [2]ed25519.PrivateKey) {
	t.Helper()
	directory := t.TempDir()
	raw := planJSON(t, plan)
	base := writeFixture(t, filepath.Join(directory, "base.json"), raw)
	args := []string{plan.SHA256, plan.RetainThrough, base}
	var private [2]ed25519.PrivateKey
	var sigs []string
	for i := range private {
		public, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		private[i] = key
		der, err := x509.MarshalPKIXPublicKey(public)
		if err != nil {
			t.Fatal(err)
		}
		args = append(args, writeFixture(t, filepath.Join(directory, fmt.Sprintf("key-%d", i)),
			pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})))
		sigs = append(sigs, writeFixture(t, filepath.Join(directory, fmt.Sprintf("base-sig-%d", i)), ed25519.Sign(key, raw)))
	}
	args = append(args, sigs...)
	return append(args, fmt.Sprintf("%x", sha256.Sum256(raw))), private
}

func proposalFixture(t *testing.T, proposal repairProposal, private [2]ed25519.PrivateKey) []string {
	t.Helper()
	directory := t.TempDir()
	raw, err := json.Marshal(proposal)
	if err != nil {
		t.Fatal(err)
	}
	args := []string{writeFixture(t, filepath.Join(directory, "proposal"), raw)}
	for i, key := range private {
		args = append(args, writeFixture(t, filepath.Join(directory, fmt.Sprintf("sig-%d", i)), ed25519.Sign(key, raw)))
	}
	return args
}

func TestFailbackRequiresExactApprovedRepair(t *testing.T) {
	data := []byte("repair fixture")
	for _, test := range []struct {
		name, mutation string
		faults         map[string]string
		calls          []string
		want           error
	}{
		{"approved exact pin", "", nil, []string{"s3"}, nil},
		{"repair still unavailable", "", map[string]string{"s3": "unavailable"}, []string{"s3", "azure"}, nil},
		{"repair bytes changed", "", map[string]string{"s3": "digest"}, []string{"s3"}, errHandoff},
		{"repair version changed", "", map[string]string{"s3": "version"}, []string{"s3"}, errHandoff},
		{"repair retention too short", "", map[string]string{"s3": "short"}, []string{"s3"}, errHandoff},
		{"publisher only", "signature", nil, nil, errRepair},
		{"wrong trusted base", "base-pin", nil, nil, errRepair},
		{"replayed approval from different base", "proposal-base", nil, nil, errRepair},
		{"different bucket", "bucket", nil, nil, errRepair},
		{"different owner", "owner", nil, nil, errRepair},
		{"different location", "location", nil, nil, errRepair},
		{"old version", "old", nil, nil, errRepair},
		{"null version", "null", nil, nil, errRepair},
	} {
		t.Run(test.name, func(t *testing.T) {
			oldPlan := planFixture(data, time.Now())
			args, keys := repairFixture(t, oldPlan)
			next := oldPlan.Replicas[0]
			next.Version = "approved-repair"
			livePlan := oldPlan
			livePlan.Replicas = slices.Clone(oldPlan.Replicas)
			livePlan.Replicas[0] = next
			client, trace := loopbackProviders(t, livePlan, data, test.faults)
			p := repairProposal{repairSchema, args[7], next}
			switch test.mutation {
			case "base-pin":
				args[7] = oldPlan.SHA256
			case "proposal-base":
				p.BaseSHA256 = oldPlan.SHA256
			case "bucket":
				p.Replica.Bucket = "different-bucket"
			case "owner":
				p.Replica.Owner = "210987654321"
			case "location":
				p.Replica.Location = "eu-west-1"
			case "old":
				p.Replica.Version = oldPlan.Replicas[0].Version
			case "null":
				p.Replica.Version = "null"
			}
			args = append(args, proposalFixture(t, p, keys)...)
			if test.mutation == "signature" {
				args[10] = args[9]
			}
			var out, audit bytes.Buffer
			err := runFailbackWith(context.Background(), client, args, &out, &audit)
			if !errors.Is(err, test.want) || !slices.Equal(trace.read(), test.calls) {
				t.Fatalf("unexpected error %v, provider calls %v; audit %s", err, trace.read(), audit.String())
			}
			if test.want == nil && !bytes.Equal(out.Bytes(), data) || test.want != nil && out.Len() != 0 {
				t.Fatal("archive output violated the failback decision")
			}
		})
	}
}

func TestRepairRefusesBadSourceBeforeWriting(t *testing.T) {
	data := []byte("repair fixture")
	plan := planFixture(data, time.Now())
	args, _ := repairFixture(t, plan)
	client, trace := loopbackProviders(t, plan, data, map[string]string{"azure": "digest"})
	var out, audit bytes.Buffer
	if err := runRepairWith(context.Background(), client, append(args, "azure", "s3"), &out, &audit); !errors.Is(err, errHandoff) ||
		out.Len() != 0 || !slices.Equal(trace.read(), []string{"azure"}) {
		t.Fatalf("rejected source reached the writer: %v, %v", err, trace.read())
	}
}

func TestRepairStagesAndReadsBackEachProvider(t *testing.T) {
	for _, target := range []string{"s3", "azure", "b2"} {
		t.Run(target, func(t *testing.T) {
			data := []byte("sealed repair fixture")
			plan := planFixture(data, time.Now())
			args, _ := repairFixture(t, plan)
			source := "s3"
			if target == "s3" {
				source = "azure"
			}
			client, baseTrace := loopbackProviders(t, plan, data, nil)
			for _, key := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
				"AZURE_STORAGE_TOKEN", "B2_KEY_ID", "B2_APPLICATION_KEY"} {
				t.Setenv("INTENTLOCK_REPAIR_"+key, "fixture")
			}
			upstream := client.Transport
			version := "new-object-version"
			if target == "azure" {
				version = "2026-12-21T16:00:00.1234567Z"
			}
			stageCalls, readbacks := 0, 0
			var destination replica
			for _, r := range plan.Replicas {
				if r.Provider == target {
					destination = r
				}
			}
			client.Transport = cloudTransport(func(req *http.Request) (*http.Response, error) {
				h := make(http.Header)
				var body []byte
				status := http.StatusOK
				if target == "b2" && slices.Contains([]string{"api.backblazeb2.com", "api005.backblazeb2.com", "pod-005.backblaze.com"}, req.URL.Host) {
					var native string
					switch filepath.Base(req.URL.Path) {
					case "b2_authorize_account":
						id, secret, ok := req.BasicAuth()
						if !ok || id != "fixture" || secret != "fixture" {
							t.Fatal("missing B2 writer authentication")
						}
						native = `{"accountId":"fixture-acct","authorizationToken":"native-token","apiInfo":{"storageApi":{"apiUrl":"https://api005.backblazeb2.com","s3ApiUrl":"https://s3.us-east-005.backblazeb2.com"}}}`
					case "b2_list_buckets":
						native = `{"buckets":[{"bucketId":"fixture-id","bucketName":"fixture-b2-bucket","bucketType":"allPrivate","fileLockConfiguration":{"value":{"isFileLockEnabled":true}}}]}`
					case "b2_get_upload_url":
						native = `{"bucketId":"fixture-id","authorizationToken":"upload-token","uploadUrl":"https://pod-005.backblaze.com/b2api/v4/b2_upload_file"}`
					case "b2_upload_file":
						stageCalls++
						actual, err := io.ReadAll(req.Body)
						req.Body.Close()
						key, keyErr := url.PathUnescape(req.Header.Get("X-Bz-File-Name"))
						until, _ := parseUTC(plan.RetainThrough)
						if err != nil || keyErr != nil || !bytes.Equal(actual, data) || key != snapshotKey(handoff{id: plan.SHA256}) ||
							req.Header.Get("Authorization") != "upload-token" ||
							req.Header.Get("X-Bz-File-Retention-Mode") != "compliance" ||
							req.Header.Get("X-Bz-File-Retention-Retain-Until-Timestamp") != fmt.Sprint(until.UnixMilli()) {
							t.Fatal("invalid B2 repair upload bytes, key or retention")
						}
						native = fmt.Sprintf(`{"fileId":%q,"bucketId":"fixture-id","fileName":%q}`, version, key)
					default:
						t.Fatal("unexpected B2 native API operation")
					}
					return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(bytes.NewBufferString(native)), Request: req}, nil
				}
				switch {
				case req.Method == http.MethodPut:
					stageCalls++
					received, err := io.ReadAll(req.Body)
					req.Body.Close()
					wantKey := "/" + snapshotKey(handoff{id: plan.SHA256})
					switch target {
					case "s3":
						if req.Header.Get("x-amz-expected-bucket-owner") != destination.Owner ||
							req.Header.Get("x-amz-object-lock-mode") != "COMPLIANCE" ||
							req.Header.Get("x-amz-object-lock-retain-until-date") != plan.RetainThrough {
							t.Fatal("S3 repair omitted owner or lock")
						}
						h.Set("x-amz-version-id", version)
					case "azure":
						wantKey = "/" + destination.Bucket + wantKey
						until, err := http.ParseTime(req.Header.Get("x-ms-immutability-policy-until-date"))
						if err != nil || until.Format(time.RFC3339) != plan.RetainThrough ||
							req.Header.Get("x-ms-immutability-policy-mode") != "Locked" {
							t.Fatal("Azure repair omitted locked retention")
						}
						status = http.StatusCreated
						h.Set("x-ms-version-id", version)
					}
					query := req.URL.Query()
					if err != nil || !bytes.Equal(received, data) || req.URL.Path != wantKey ||
						len(query) != 0 && !(len(query) == 1 && query.Get("x-id") == "PutObject") {
						t.Fatalf("unexpected repair request path %s, query %v, body length %d: %v",
							req.URL.Path, query, len(received), err)
					}
				case req.URL.Query().Get("versionId") == version || req.URL.Query().Get("versionid") == version:
					if stageCalls != 1 {
						t.Fatal("readback preceded the write")
					}
					readbacks++
					if _, lock := req.URL.Query()["retention"]; lock {
						body = []byte("<Retention><Mode>COMPLIANCE</Mode><RetainUntilDate>" + plan.RetainThrough + "</RetainUntilDate></Retention>")
						break
					}
					body = data
					h.Set("x-amz-version-id", version)
					h.Set("x-amz-object-lock-mode", "COMPLIANCE")
					h.Set("x-amz-object-lock-retain-until-date", plan.RetainThrough)
					h.Set("x-ms-version-id", version)
					h.Set("x-ms-immutability-policy-mode", "locked")
					until, _ := parseUTC(plan.RetainThrough)
					h.Set("x-ms-immutability-policy-until-date", until.Format(http.TimeFormat))
				default:
					return upstream.RoundTrip(req)
				}
				h.Set("Content-Length", fmt.Sprint(len(body)))
				return &http.Response{StatusCode: status, Header: h, ContentLength: int64(len(body)),
					Body: io.NopCloser(bytes.NewReader(body)), Request: req}, nil
			})
			var out, audit bytes.Buffer
			if err := runRepairWith(context.Background(), client, append(args, source, target), &out, &audit); err != nil {
				t.Fatalf("repair failed: %v, %s", err, audit.String())
			}
			var candidate repairProposal
			if err := json.Unmarshal(out.Bytes(), &candidate); err != nil || candidate.BaseSHA256 != args[7] ||
				candidate.Replica.Version != version || candidate.Replica.Provider != target ||
				stageCalls != 1 || readbacks < 1 || target == "b2" && readbacks != 2 ||
				!slices.Equal(baseTrace.read(), []string{source}) {
				t.Fatalf("repair did not verify the exact new version: %s", out.String())
			}
		})
	}
}

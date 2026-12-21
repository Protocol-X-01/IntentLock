// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

func TestFetchRequiresExactRetainedVersion(t *testing.T) {
	const raw = "fixture archive"
	now := time.Date(2026, time.December, 21, 18, 0, 0, 0, time.UTC)
	until := now.Add(2 * time.Hour)
	h := handoff{bucket: "intentlock-handoff-test", owner: "123456789012", version: "pinned-version",
		id: fmt.Sprintf("%x", sha256.Sum256([]byte(raw))), retainThrough: now.Add(time.Hour)}
	for _, tc := range []struct {
		name, version, mode, content string
		retained                     time.Time
		want                         bool
	}{
		{"approved", h.version, "COMPLIANCE", raw, until, true},
		{"wrong-version", "newer-version", "COMPLIANCE", raw, until, false},
		{"unversioned", "", "COMPLIANCE", raw, until, false},
		{"governance", h.version, "GOVERNANCE", raw, until, false},
		{"insufficient-retention", h.version, "COMPLIANCE", raw, now.Add(time.Minute), false},
		{"wrong-bytes", h.version, "COMPLIANCE", "different bytes", until, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				expected := "/" + h.bucket + "/intentlock/snapshots/" + h.id + ".ils"
				if req.Method != "GET" || req.URL.Path != expected || req.URL.Query().Get("versionId") != h.version ||
					req.Header.Get("x-amz-expected-bucket-owner") != h.owner {
					t.Error("reader did not request the exact version and bucket owner")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.Header().Set("x-amz-version-id", tc.version)
				w.Header().Set("x-amz-object-lock-mode", tc.mode)
				w.Header().Set("x-amz-object-lock-retain-until-date", tc.retained.Format(time.RFC3339))
				w.Header().Set("Content-Length", strconv.Itoa(len(tc.content)))
				_, _ = w.Write([]byte(tc.content))
			}))
			defer server.Close()
			client := s3.NewFromConfig(aws.Config{
				Region: "us-east-1", Credentials: credentials.NewStaticCredentialsProvider("test", "test", "test"),
				HTTPClient: server.Client(), RetryMaxAttempts: 1,
			}, func(o *s3.Options) {
				o.BaseEndpoint = &server.URL
				o.UsePathStyle = true
			})
			got, err := fetch(context.Background(), client, h, now)
			if tc.want {
				if err != nil || string(got) != raw {
					t.Fatalf("valid version rejected: %v", err)
				}
			} else if err == nil || len(got) != 0 {
				t.Fatal("invalid version yielded content")
			}
		})
	}
}

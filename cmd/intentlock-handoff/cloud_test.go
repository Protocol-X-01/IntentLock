// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

type cloudTransport func(*http.Request) (*http.Response, error)

func (f cloudTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestAzureExactLockedVersion(t *testing.T) {
	const data = "sealed snapshot"
	now := time.Now().UTC()
	version := now.Add(-time.Minute).Format(time.RFC3339Nano)
	h := handoff{bucket: "handoff-test", version: version, id: fmt.Sprintf("%x", sha256.Sum256([]byte(data))),
		retainThrough: now.Add(time.Hour)}
	for _, test := range []struct {
		name, mode, body string
		versionIDs       []string
		retained         time.Time
		want             bool
	}{
		{"locked", "Locked", data, []string{version}, now.Add(2 * time.Hour), true},
		{"unpinned", "Locked", data, nil, now.Add(2 * time.Hour), false},
		{"duplicate-version", "Locked", data, []string{version, version}, now.Add(2 * time.Hour), false},
		{"different-version", "Locked", data, []string{now.Format(time.RFC3339Nano)}, now.Add(2 * time.Hour), false},
		{"unlocked", "Unlocked", data, []string{version}, now.Add(2 * time.Hour), false},
		{"short", "Locked", data, []string{version}, now.Add(time.Minute), false},
		{"changed", "Locked", data + "!", []string{version}, now.Add(2 * time.Hour), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			client := &http.Client{Transport: cloudTransport(func(req *http.Request) (*http.Response, error) {
				if req.Method != http.MethodGet || req.URL.Host != "account.blob.core.windows.net" ||
					req.URL.Path != "/"+h.bucket+"/"+snapshotKey(h) || req.URL.Query().Get("versionid") != h.version ||
					req.Header.Get("Authorization") != "Bearer fixture" {
					t.Fatal("unexpected Azure version read")
				}
				header := make(http.Header)
				for _, id := range test.versionIDs {
					header.Add("x-ms-version-id", id)
				}
				header.Set("x-ms-immutability-policy-mode", test.mode)
				header.Set("x-ms-immutability-policy-until-date", test.retained.Format(http.TimeFormat))
				return &http.Response{StatusCode: http.StatusOK, Header: header,
					ContentLength: int64(len(test.body)), Body: io.NopCloser(strings.NewReader(test.body))}, nil
			})}
			result, err := fetchAzure(context.Background(), client, "account", "fixture", h)
			if test.want {
				if err != nil || string(result) != data {
					t.Fatalf("valid version rejected: %v", err)
				}
			} else if err == nil || len(result) != 0 {
				t.Fatal("invalid version yielded content")
			}
		})
	}
}

type b2Fixture struct {
	t                *testing.T
	h                handoff
	content, version string
	mode             types.ObjectLockRetentionMode
	retained         time.Time
	readRetention    bool
}

func (f *b2Fixture) GetObject(_ context.Context, in *s3.GetObjectInput, _ ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	f.checkScope(in.Bucket, in.Key, in.VersionId)
	return &s3.GetObjectOutput{VersionId: &f.version, Body: io.NopCloser(strings.NewReader(f.content)),
		ContentLength: aws.Int64(int64(len(f.content)))}, nil
}

func (f *b2Fixture) GetObjectRetention(_ context.Context, in *s3.GetObjectRetentionInput, _ ...func(*s3.Options)) (*s3.GetObjectRetentionOutput, error) {
	f.checkScope(in.Bucket, in.Key, in.VersionId)
	f.readRetention = true
	return &s3.GetObjectRetentionOutput{Retention: &types.ObjectLockRetention{Mode: f.mode, RetainUntilDate: &f.retained}}, nil
}

func (f *b2Fixture) checkScope(bucket, key, version *string) {
	f.t.Helper()
	if aws.ToString(bucket) != f.h.bucket || aws.ToString(key) != snapshotKey(f.h) || aws.ToString(version) != f.h.version {
		f.t.Fatal("bytes and retention must use the same approved object version")
	}
}

func TestB2BindsRetentionToExactVersion(t *testing.T) {
	const data = "sealed snapshot"
	now := time.Now().UTC()
	h := handoff{bucket: "handoff-test", version: "approved", id: fmt.Sprintf("%x", sha256.Sum256([]byte(data))),
		retainThrough: now.Add(time.Hour)}
	for _, test := range []struct {
		name, version, content string
		mode                   types.ObjectLockRetentionMode
		horizon                time.Duration
		want, readRetention    bool
	}{
		{"approved", h.version, data, types.ObjectLockRetentionModeCompliance, 2 * time.Hour, true, true},
		{"wrong-version", "latest", data, types.ObjectLockRetentionModeCompliance, 2 * time.Hour, false, false},
		{"wrong-content", h.version, data + "!", types.ObjectLockRetentionModeCompliance, 2 * time.Hour, false, false},
		{"governance", h.version, data, types.ObjectLockRetentionModeGovernance, 2 * time.Hour, false, true},
		{"short", h.version, data, types.ObjectLockRetentionModeCompliance, time.Minute, false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			client := &b2Fixture{t: t, h: h, content: test.content, version: test.version,
				mode: test.mode, retained: now.Add(test.horizon)}
			result, err := fetchB2(context.Background(), client, h)
			if test.want {
				if err != nil || string(result) != data {
					t.Fatalf("valid version rejected: %v", err)
				}
			} else if err == nil || len(result) != 0 {
				t.Fatal("invalid version yielded content")
			}
			if client.readRetention != test.readRetention {
				t.Fatal("unexpected retention lookup")
			}
		})
	}
}

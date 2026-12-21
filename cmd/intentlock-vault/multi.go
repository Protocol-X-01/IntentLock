// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

const manifestPrefix = "mc1."

var manifestFailure = errors.New("missing or invalid multi-cloud checkpoint")
var providerNames = [3]string{"s3", "azure", "b2"}

type replica interface {
	stage(context.Context, checkpoint, []byte, time.Time) (string, error)
	load(context.Context, checkpoint) ([]byte, time.Time, error)
}
type manifest struct {
	Scope string    `json:"targets"`
	IDs   [3]string `json:"s3_azure_b2"`
}

func (m manifest) encode() string {
	return manifestPrefix + base64.RawURLEncoding.EncodeToString(canonical(m))
}
func parseManifest(s, scope string) (manifest, error) {
	var m manifest
	if !strings.HasPrefix(s, manifestPrefix) || len(s) > 8192 {
		return m, manifestFailure
	}
	raw, e := base64.RawURLEncoding.Strict().DecodeString(s[len(manifestPrefix):])
	if e != nil || decode(raw, &m) != nil || m.Scope != scope || !digestPattern.MatchString(m.Scope) || m.encode() != s || !azureVersion(m.IDs[1]) {
		return manifest{}, manifestFailure
	}
	for _, id := range m.IDs {
		if !validVersion(id) {
			return manifest{}, manifestFailure
		}
	}
	return m, nil
}
func validVersion(id string) bool {
	return len(id) > 0 && len(id) <= 1024 && id != "null" && !strings.HasPrefix(id, manifestPrefix) && strings.IndexFunc(id, func(r rune) bool { return r < 33 || r > 126 }) < 0
}

type multi struct {
	*cloud
	stores [3]replica
	scope  string
}

func newMulti(primary *cloud, az, b2 replica, scope string) *multi {
	return &multi{primary, [3]replica{primary, az, b2}, scope}
}
func (m *multi) stage(ctx context.Context, c checkpoint, b []byte, until time.Time) (string, error) {
	refs := manifest{Scope: m.scope}
	// Stage sequentially. Stop before incurring another irreversible retention
	// commitment if a previous provider cannot confirm its pinned copy.
	for i, s := range m.stores {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		id, err := s.stage(ctx, c, b, until)
		if err != nil || !validVersion(id) {
			return "", fmt.Errorf("%s staging failed, reconcile retained objects", providerNames[i])
		}
		pinned := c
		pinned.Version = id
		data, retained, err := s.load(ctx, pinned)
		if err != nil || !bytes.Equal(data, b) || retained.Before(until) {
			return "", fmt.Errorf("%s staged readback failed", providerNames[i])
		}
		refs.IDs[i] = id
	}
	return refs.encode(), nil
}

type observation struct {
	data  []byte
	until time.Time
	err   error
}

func (m *multi) load(ctx context.Context, c checkpoint) ([]byte, time.Time, error) {
	refs, e := parseManifest(c.Version, m.scope)
	if e != nil {
		return nil, time.Time{}, e
	}
	var results [3]observation
	var wg sync.WaitGroup
	for i, s := range m.stores {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pinned := c
			pinned.Version = refs.IDs[i]
			b, t, e := s.load(ctx, pinned)
			results[i] = observation{b, t, e}
		}()
	}
	wg.Wait()
	if ctx.Err() != nil {
		return nil, time.Time{}, ctx.Err()
	}
	var failures []string
	earliest := results[0].until
	for i, r := range results {
		if r.err != nil || len(r.data) == 0 || hash(r.data) != c.Digest || r.until.IsZero() {
			failures = append(failures, providerNames[i])
		}
		if r.until.Before(earliest) {
			earliest = r.until
		}
	}
	if len(failures) > 0 {
		return nil, time.Time{}, fmt.Errorf("replica verification failed: %s", strings.Join(failures, ","))
	}
	if !bytes.Equal(results[0].data, results[1].data) || !bytes.Equal(results[0].data, results[2].data) {
		return nil, time.Time{}, invalid
	}
	// The caller authenticates the common bytes against the pinned key and
	// compares the earliest retention date to the signed deadline.
	return results[0].data, earliest, nil
}

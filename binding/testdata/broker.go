// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

type envelope struct {
	Profile, Previous string
	Issued            int64
	Index             uint64
	Facts             Facts
	PlanDigest        string
}
type grant struct {
	Profile, Previous, Session           string
	Index                                uint64
	Issued, Expires                      int64
	Task, Tool, PlanDigest, TargetDigest string
	Action                               uint16
}
type outcome struct {
	verdict
	Queue   string `json:"queue"`
	Trial   string `json:"trial"`
	Job     string `json:"sandbox_job,omitempty"`
	Binding string `json:"binding_sha256,omitempty"`
}

func signedFile(file, key, domain string, v any) ([]byte, error) {
	raw, e := readPrivate(file, 4096)
	s, se := readPrivate(file+".sig", 64)
	k, ke := hex.DecodeString(key)
	if e != nil || se != nil || ke != nil || len(k) != 32 || !canonical(raw, v) || !ed25519.Verify(k, append([]byte("IntentLock/G7/"+domain+"/v1\n"), raw...), s) {
		return nil, errClosed
	}
	return raw, nil
}
func (j *Journal) assess(ctx context.Context, file string, m envelope, d verdict) (outcome, int64) {
	r := outcome{verdict: d, Queue: "manual_review", Trial: "not_eligible"}
	if !d.Review {
		r.Queue = "no_signal"
		return r, 0
	}
	if d.Incomplete || d.Reason == "sensitive_read_then_pivot" || d.Reason == "unrequested_high_impact" || m.PlanDigest == "" {
		return r, 0
	}
	r.Trial = "unverified"
	var g grant
	sig, e := signedFile(file+".grant", j.Authority, "grant", &g)
	if e != nil {
		return r, 0
	}
	raw, e := readPrivate(file+".plan", 16384)
	if e != nil || hash(raw) != m.PlanDigest {
		return r, 0
	}
	p, ok := decodePlan(raw)
	if !ok || p.Action != m.Facts.Action || j.Catalog[p.Tool] != p.Action || p.Action == 0 {
		return r, 0
	}
	now := time.Now().Unix()
	if g.Profile != m.Profile || g.Previous != m.Previous || g.Session != m.Facts.Session || g.Index != m.Index || g.Issued > m.Issued || g.Issued <= 0 || g.Expires <= now || g.Expires-g.Issued > 300 || g.Task != p.Task || g.Tool != p.Tool || g.PlanDigest != m.PlanDigest || g.Action != p.Action || !validHex(g.TargetDigest, 32) {
		return r, 0
	}
	r.Binding = hash(sig)
	r.Trial = "unsupported"
	effect, ok := simulate(raw)
	if !ok || effect.TargetDigest != g.TargetDigest {
		return r, 0
	}
	r.Trial = "unavailable"
	job, e := trial(ctx, filepath.Dir(j.exe), j.Outbox, raw, effect)
	if e != nil || time.Now().Unix() >= g.Expires {
		return r, 0
	}
	r.Trial = "matched"
	r.Job = job
	r.Queue = "bound_review"
	return r, g.Expires
}
func (j *Journal) ingest(ctx context.Context, pin, file string) error {
	var m envelope
	raw, e := signedFile(file, j.Monitor, "event", &m)
	if e != nil || m.Profile != pin || m.Previous != j.prev || m.PlanDigest != "" && !validHex(m.PlanDigest, 32) {
		return errClosed
	}
	c, e := j.load(ctx)
	now := time.Now().Unix()
	if e != nil || m.Index != c.Count+1 || m.Issued > now || m.Issued < now-300 || m.Issued < c.Updated {
		return errClosed
	}
	d, e := c.appendEvent(m.Facts, m.Issued)
	if e != nil {
		return errClosed
	}
	result, expires := j.assess(ctx, file, m, d)
	audit, _ := json.Marshal(result)
	c.Audit = hash(append(raw, audit...))
	result.Receipt, e = j.commit(ctx, &c)
	if e != nil || expires != 0 && time.Now().Unix() >= expires {
		return errClosed
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}

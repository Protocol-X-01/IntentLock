// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"context"
	"encoding/json"
	"path/filepath"
	"time"
)

func (j *Journal) refundProfile() bool {
	k := j.Settlement
	if k == "" {
		return j.Refund == (RefundScope{})
	}
	return validHex(k, 32) && k != j.Authority && k != j.Registry && k != j.Monitor && k != j.Public && j.Refund.valid() && j.Scope.Tool == "" && (j.Rules.Role == "finance_clerk" || j.Rules.Role == "finance_manager")
}
func fresh(start, end, now int64) bool {
	return start > 0 && start <= now && end > now && end-start <= 120
}
func (j *Journal) reconcile(ctx context.Context, file string, raw []byte, m envelope, c *checkpoint, d verdict, resource string) (outcome, int64) {
	r := outcome{verdict: d, Queue: "manual_review", Trial: "not_eligible"}
	if d.Incomplete || c.Reconciled != "" || c.Flow & ^Business != 0 || d.Reason == "sensitive_read_then_pivot" || d.Reason == "no_signal" || m.Facts.Partial {
		return r, 0
	}
	r.Trial = "unverified"
	plan, e := readPrivate(file+".plan", 16384)
	if e != nil || hash(plan) != m.PlanDigest {
		return r, 0
	}
	p, ok := decodePlan(plan)
	if !ok || p.Task != j.Scope.Task || p.Action != m.Facts.Action {
		return r, 0
	}
	var a Attestation
	signed, e := signedFile(file+".resource", j.Registry, "resource", &a)
	if e != nil || hash(signed) != resource || !a.Claims.Explicit || a.Claims.Resource != j.Refund.Order {
		return r, 0
	}
	var b Balance
	statement, e := signedFile(file+".balance", j.Settlement, "balance", &b)
	now := time.Now().Unix()
	s := j.Refund
	if e != nil || !fresh(b.Issued, b.Expires, now) || b.Issued < a.Issued || b.Event != hash(raw) || b.Resource != resource || b.Profile != m.Profile || b.Principal != j.Scope.Principal || b.Order != s.Order || b.Instrument != s.Instrument || b.Currency != s.Currency || b.Total != a.Claims.OrderCents || b.Remaining > b.Total || b.Remaining < s.Amount || !validHex(b.Version, 32) {
		return r, 0
	}
	var g Mandate
	consent, e := signedFile(file+".mandate", j.Authority, "mandate", &g)
	if e != nil || !fresh(g.Issued, g.Expires, now) || g.Issued < b.Issued || g.Balance != hash(statement) || g.Event != b.Event || g.Task != p.Task || g.Plan != m.PlanDigest || g.Session != m.Facts.Session || g.Index != m.Index || g.Target != s.target() || g.Amount != s.Amount {
		return r, 0
	}
	r.Trial = "unsupported"
	dry := DryRun{s, p, b.Remaining}
	expected, ok := dry.apply()
	if !ok {
		return r, 0
	}
	input, _ := json.Marshal(dry)
	r.Trial = "unavailable"
	job, e := trial(ctx, filepath.Dir(j.exe), j.Outbox, input, expected)
	deadline := min(b.Expires, g.Expires, a.Expires)
	if e != nil || time.Now().Unix() >= deadline {
		return r, 0
	}
	r.Queue = "financial_review"
	r.Job = job
	r.Binding = hash(consent)
	r.Trial = "original_destination_matched"
	c.Reconciled = r.Binding
	return r, deadline
}

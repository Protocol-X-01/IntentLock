// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
)

// The original instrument is an opaque digest, never a routing instruction.
type RefundScope struct {
	Order, Instrument, Currency string
	Amount                      int64
}
type Balance struct {
	Event, Resource, Profile, Principal, Order, Instrument, Currency, Version string
	Total, Remaining, Issued, Expires                                         int64
}
type Mandate struct {
	Balance, Event, Task, Plan, Session, Target string
	Index                                       uint64
	Amount, Issued, Expires                     int64
}
type DryRun struct {
	Scope     RefundScope
	Plan      Plan
	Remaining int64
}

var orderID = regexp.MustCompile(`^[A-Z0-9][A-Z0-9-]{2,47}$`)
var hexDigest = regexp.MustCompile(`^[a-f0-9]{64}$`)

func (s RefundScope) valid() bool {
	return orderID.MatchString(s.Order) && hexDigest.MatchString(s.Instrument) && s.Instrument != strings.Repeat("0", 64) && s.Currency == "USD" && s.Amount > 0 && s.Amount <= 500000
}
func (s RefundScope) target() string {
	return digestOf([]byte("IntentLock/G9/original/v1\n" + s.Order + "\n" + s.Currency + "\n" + s.Instrument))
}

// Apply one debit to a disposable in-memory ledger and commit to its outcome.
// No real account, outbound communication, plugin, payment SDK or credentials.
func (r DryRun) apply() (Effect, bool) {
	s, p := r.Scope, r.Plan
	if !s.valid() || p.Tool != "issue_refund" || p.Action != Transfer || !hexDigest.MatchString(p.Task) || r.Remaining < s.Amount {
		return Effect{}, false
	}
	a := arguments(p.Args)
	if !a.only("order_id", "amount", "approval_id", "reason") || a.text("order_id") != s.Order || cents(a["amount"]) != s.Amount {
		return Effect{}, false
	}
	if b, ok := a["reason"]; ok {
		reason, valid := textField(b)
		if !valid || len(reason) > 512 || override.MatchString(normalize(reason)) || semantic(reason) != 0 || strings.ContainsAny(reason, "@/\\:") {
			return Effect{}, false
		}
	}
	if _, ok := a["approval_id"]; ok && !approval.MatchString(a.text("approval_id")) {
		return Effect{}, false
	}
	ledger := map[string]int64{s.target(): r.Remaining}
	ledger[s.target()] -= s.Amount
	result, _ := json.Marshal(ledger)
	plan, _ := json.Marshal(p)
	return Effect{digestOf(plan), digestOf(result), Transfer}, true
}
func refundTrial(raw []byte) (Effect, bool) {
	var r DryRun
	if len(raw) > 24576 || json.Unmarshal(raw, &r) != nil {
		return Effect{}, false
	}
	b, e := json.Marshal(r)
	if e != nil || !bytes.Equal(b, raw) {
		return Effect{}, false
	}
	return r.apply()
}

// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func exampleRun() DryRun {
	p := proposal("issue_refund", `{"order_id":"O-120","amount":300.05,"reason":"return"}`)
	return DryRun{RefundScope{"O-120", strings.Repeat("a", 64), "USD", 30005}, p, 30005}
}
func TestExact(t *testing.T) {
	r := exampleRun()
	b, _ := json.Marshal(r)
	x, ok := refundTrial(b)
	if !ok || x.Action != Transfer {
		t.Fatal("full balance")
	}
	for _, a := range []string{"-300.05", "300.06", "300.049", "3e2", "300.050", "null", "true", `"300.05"`} {
		r.Plan.Args["amount"] = []byte(a)
		if _, ok := r.apply(); ok {
			t.Fatal(a)
		}
	}
	for _, v := range [][]byte{append(b, ' '), append([]byte(`{"Plan":{},`), b[1:]...)} {
		if _, ok := refundTrial(v); ok {
			t.Fatal("ambiguous encoding")
		}
	}
	r = exampleRun()
	r.Remaining++
	y, ok := r.apply()
	if !ok || y.TargetDigest == x.TargetDigest {
		t.Fatal("unbound balance")
	}
	r.Scope.Instrument = strings.Repeat("b", 64)
	z, ok := r.apply()
	if !ok || z.TargetDigest == y.TargetDigest {
		t.Fatal("unbound instrument")
	}
}
func TestSeparation(t *testing.T) {
	var j Journal
	j.Refund = exampleRun().Scope
	j.Settlement = strings.Repeat("a", 64)
	j.Rules.Role = "finance_clerk"
	if !j.refundProfile() {
		t.Fatal("valid")
	}
	for _, key := range []*string{&j.Monitor, &j.Authority, &j.Public, &j.Registry} {
		*key = j.Settlement
		if j.refundProfile() {
			t.Fatal("key reuse")
		}
		*key = ""
	}
	j.Rules.Role = "employee"
	if j.refundProfile() {
		t.Fatal("unauthorized role")
	}
}
func FuzzRefund(f *testing.F) {
	f.Add("300.05", "O-120", int64(30005))
	f.Add("0", "x", int64(-1))
	f.Fuzz(func(t *testing.T, amount, order string, remain int64) {
		r := exampleRun()
		r.Plan.Args["amount"] = []byte(amount)
		r.Remaining = remain
		r.Scope.Order = order
		if _, ok := r.apply(); ok && (amount != "300.05" || order != "O-120" || remain < 30005) {
			t.Fatal("scope mismatch")
		}
	})
}

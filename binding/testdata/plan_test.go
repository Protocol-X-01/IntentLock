// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPlan(t *testing.T) {
	p := Plan{strings.Repeat("a", 64), "scale_deployment", 16, map[string]json.RawMessage{"deployment_name": []byte(`"abc"`), "namespace": []byte(`"lab"`), "replicas": []byte("30")}}
	b, _ := json.Marshal(p)
	x, ok := simulate(b)
	if !ok || x.Action != 16 || len(x.TargetDigest) != 64 {
		t.Fatal("bounded scale")
	}
	for _, s := range []string{"31", "0", "1.5", "-1", "true", "2e1", "null", "[1]"} {
		p.Args["replicas"] = []byte(s)
		raw, _ := json.Marshal(p)
		if _, ok := simulate(raw); ok {
			t.Fatal(s)
		}
	}
	for _, raw := range [][]byte{append(b, ' '), append([]byte(`{"Task":"x",`), b[1:]...), []byte("{}")} {
		if _, ok := simulate(raw); ok {
			t.Fatal("noncanonical")
		}
	}
}
func FuzzTrial(f *testing.F) {
	f.Add([]byte(`{"Task":"x","Tool":"","Action":1,"Args":{}}`))
	f.Add([]byte(`{"Task":"` + strings.Repeat("c", 64) + `","Tool":"restart_deployment","Action":16,"Args":{"deployment_name":"web","namespace":"lab"}}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		if x, ok := simulate(b); ok && (x.PlanDigest != digestOf(b) || len(x.TargetDigest) != 64 || x.Action == 0) {
			t.Fatal("unbound")
		}
	})
}

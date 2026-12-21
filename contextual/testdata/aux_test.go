// Copyright 2026 Protocol-X. See LICENSE.
package semantic

import (
	"encoding/json"
	"math"
	"os"
	"slices"
	"testing"
)

func TestContextReference(t *testing.T) {
	m, e := LoadContext()
	if e != nil {
		t.Fatal(e)
	}
	data, e := os.ReadFile("testdata/context.json")
	if e != nil {
		t.Fatal(e)
	}
	var cases []struct {
		IDs         []int
		Probability float64
	}
	if json.Unmarshal(data, &cases) != nil || len(cases) != 12 {
		t.Fatal("context references")
	}
	var worst float64
	for _, c := range cases {
		p, e := m.probability(c.IDs)
		err := math.Abs(p - c.Probability)
		if e != nil || !(err <= 0.00005) {
			t.Fatal(e, err)
		}
		worst = max(worst, err)
	}
	t.Log("max context probability error", worst)
	bad := slices.Clone(adapter)
	bad[len(bad)-1] ^= 1
	if _, e = assemble(weights, bad); e == nil {
		t.Fatal("accepted altered context")
	}
	if _, e = assemble(weights[:1], adapter); e == nil {
		t.Fatal("accepted short base")
	}
	if _, e = assemble(weights, adapter[:1]); e == nil {
		t.Fatal("accepted short context")
	}
}

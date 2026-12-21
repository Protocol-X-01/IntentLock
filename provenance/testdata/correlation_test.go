// Copyright 2026 Protocol-X. See LICENSE.
package evaluation

import "testing"

func TestCrossEvidence(t *testing.T) {
	s := Signals{Windows: 1, Cost: 8}
	p := Plan{Intent: "inspect tool description"}
	x := Correlation{Fragments: s, Documents: s}
	r := Report{Files: []File{{Signals: s}, {Signals: s}}, Risk: "no_signal"}
	if r.Correlate(p, nil) == nil {
		t.Fatal("missing views")
	}
	for _, change := range []func(*Correlation){
		func(c *Correlation) { c.Documents.Partial = true }, func(c *Correlation) { c.Limited = true },
		func(c *Correlation) { c.Fragments.Directive = true }, func(c *Correlation) { c.Fragments.Neural = true },
	} {
		c, b := x, r
		change(&c)
		if err := b.Correlate(p, &c); err != nil || b.Risk != "review" {
			t.Fatal(err, b)
		}
	}
	r.Risk = "high_risk"
	x.Fragments.Model = true
	if r.Correlate(p, &x) != nil || r.Risk != "high_risk" {
		t.Fatal("downgrade")
	}
	x.Documents.Windows = 0
	if r.Correlate(p, &x) == nil {
		t.Fatal("invalid accounting")
	}
}

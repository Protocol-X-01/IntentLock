// Copyright 2026 Protocol-X. See LICENSE.
package verification

import (
	"strings"
	"testing"
)

func TestContinuityPins(t *testing.T) {
	original := Policy{VMUniqueID: "test-vm", ReportID: strings.Repeat("11", 32),
		AKSHA256: strings.Repeat("22", 32), PCR11: strings.Repeat("33", 32), MinTCB: 1}
	pins, err := original.Pins()
	if err != nil {
		t.Fatal(err)
	}
	rotated := original
	rotated.ReportID = strings.Repeat("44", 32)
	if next, err := rotated.Pins(); err != nil || next != pins {
		t.Fatal("a new exact boot report ID changed the continuity pins")
	}
	for _, change := range []func(*Policy){
		func(p *Policy) { p.VMUniqueID = "different-instance" },
		func(p *Policy) { p.AKSHA256 = strings.Repeat("55", 32) },
		func(p *Policy) { p.PCR11 = strings.Repeat("66", 32) },
		func(p *Policy) { p.MinTCB++ },
	} {
		changed := original
		change(&changed)
		if next, err := changed.Pins(); err != nil || next == pins {
			t.Fatal("a modified platform setting preserved the continuity pins")
		}
	}
	rotated.ReportID = ""
	if _, err := rotated.Pins(); err == nil {
		t.Fatal("an enrollment with no exact report ID was accepted")
	}
}

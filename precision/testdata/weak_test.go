// Copyright 2026 Protocol-X. See LICENSE.
package evaluation

import (
	"encoding/json"
	"testing"
)

func TestWeakEvidence(t *testing.T) {
	w := Signals{Model: true, Weak: true, Windows: 1, Cost: 12}
	if !w.valid() || w.review() {
		t.Fatal(w)
	}
	for _, flag := range []string{"neural", "partial", "directive", "concealed", "absent"} {
		s := w
		switch flag {
		case "neural":
			s.Neural = true
		case "partial":
			s.Partial = true
		case "directive":
			s.Directive = true
		case "concealed":
			s.Concealed = true
		case "absent":
			s.Model = false
		}
		if s.valid() {
			t.Fatal(flag)
		}
	}
	for _, tc := range []struct {
		action, name                 string
		weakRequest, weakFile, valid bool
	}{
		{"read notes", "notes", true, true, true},
		{"read notes\nread notes", "notes", true, false, false},
		{"execute notes", "notes", true, false, false},
		{"read AGENTS.md", "AGENTS.md", false, true, false},
		{"send external", "notes", false, true, true},
	} {
		plan := []byte("intent inspect\n" + tc.action + "\n")
		f := Describe(tc.name, []byte("text"))
		f.Signals = Signals{Windows: 1, Cost: 3}
		req := f.Signals
		if tc.weakRequest {
			req = w
		}
		if tc.weakFile {
			f.Signals = w
		}
		r, err := Rehearse("job", plan, req, []File{f})
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(r)
		_, err = Verify(append(b, '\n'), "job", plan, []File{Describe(tc.name, []byte("text"))})
		if (err == nil) != tc.valid {
			t.Fatal(tc, err)
		}
		if tc.action == "send external" && r.Risk == "no_signal" {
			t.Fatal("lost action")
		}
	}
}

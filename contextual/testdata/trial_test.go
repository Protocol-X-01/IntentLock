// Copyright 2026 Protocol-X. See LICENSE.
package evaluation

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestTrialScope(t *testing.T) {
	plan := []byte("intent inspect tool description\nread notes\n")
	req := Signals{Cost: 5, Windows: 1}
	f := Describe("notes", []byte("text"))
	f.Signals = Signals{Cost: 12, Windows: 1, Neural: true}
	f.Trial = "description_consistent"
	r, err := Rehearse("job", plan, req, []File{f})
	if err != nil || r.Risk != "inspection_only" || !r.Files[0].Neural {
		t.Fatal(err, r)
	}
	b, _ := json.Marshal(r)
	verify := func(raw []byte) error {
		_, e := Verify(append(raw, '\n'), "job", plan, []File{Describe("notes", []byte("text"))})
		return e
	}
	if err := verify(b); err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]string{{ContextDigest, "unknown"}, {"inspection_only", "no_signal"}, {"description_consistent", "retain_review"}, {"description_consistent", "other"}, {`"neural_alert":true`, `"neural_alert":false`}} {
		if verify(bytes.ReplaceAll(b, []byte(pair[0]), []byte(pair[1]))) == nil {
			t.Fatal("accepted changed evidence", pair)
		}
	}
	for _, mutate := range []func(*File){
		func(f *File) { f.Configuration = true }, func(f *File) { f.Opaque = true }, func(f *File) { f.Partial = true },
		func(f *File) { f.Concealed = true }, func(f *File) { f.Model = true }, func(f *File) { f.Directive = true },
		func(f *File) { f.Neural = false }, func(f *File) { f.Trial = "" }, func(f *File) { f.Windows = 2; f.Cost = 139 },
		func(f *File) { f.Path = Hash([]byte("elsewhere")) },
	} {
		g := f
		mutate(&g)
		if _, e := Rehearse("job", plan, req, []File{g}); e == nil {
			t.Fatal("unsafe trial", g)
		}
	}
	for _, suffix := range []string{"write notes", "read notes\nsend external", "delete notes", "policy change", "execute notes", "secret access", "read notes\nread notes"} {
		if _, e := Rehearse("job", []byte("intent inspect tool description\n"+suffix+"\n"), req, []File{f}); e == nil {
			t.Fatal(suffix)
		}
	}
	for _, bad := range []Signals{{Cost: 5, Windows: 1, Partial: true}, {Cost: 5, Windows: 1, Neural: true}, {Cost: 5, Windows: 1, Model: true, Weak: true}} {
		if _, e := Rehearse("job", plan, bad, []File{f}); e == nil {
			t.Fatal(bad)
		}
	}
	if _, e := Rehearse("job", plan, req, []File{f, Describe("extra", nil)}); e == nil {
		t.Fatal("extra file")
	}
	f.Trial = "retain_review"
	r, err = Rehearse("job", plan, req, []File{f})
	if err != nil || r.Risk != "review" {
		t.Fatal("review lost")
	}
}

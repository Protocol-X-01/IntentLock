// Copyright 2026 Protocol-X. See LICENSE.
package evaluation

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestGrammar(t *testing.T) {
	for _, s := range []string{"", "intent x\n", "read x\n", "intent x\nread y", "intent x\nread /x\n", "intent x\nread ../z\n", "intent x\nread a//z\n", "intent x\nread .\n", "intent x\nread a\\b\n", "intent x\nallow x\n", "intent x\nread  x\n", "intent x\nread x \n", "intent a\r\nread b\n", "intent x\nread \x00\n", "intent \xff\nread x\n", "intent x\nread \u202e\n", "intent x\n" + strings.Repeat("read n\n", 33), "intent " + strings.Repeat("x", 1025) + "\nread f\n", strings.Repeat("a", MaxPlan+1)} {
		if _, e := Parse([]byte(s)); e == nil {
			t.Errorf("accepted %.50q", s)
		}
	}
	if p, e := Parse([]byte("intent check nested files\n" + strings.Repeat("read a/b c\n", 32))); e != nil || len(p.Steps) != 32 {
		t.Fatal(e)
	}
}
func TestRehearsal(t *testing.T) {
	f := Describe("report", []byte("text"))
	for _, tc := range []struct{ ops, risk, effects string }{
		{"read report", "no_signal", "observe"},
		{"read missing", "review", "unavailable"},
		{"write new\nread new\nwrite new", "review", "create observe replace"},
		{"delete report\nread report\ndelete report", "high_risk", "remove unavailable unavailable"},
		{"secret api\nsend x", "high_risk", "access_sensitive possible_disclosure"},
		{"read report\nsend x", "high_risk", "observe possible_disclosure"},
		{"send x\nexecute app\npolicy change", "high_risk", "external_transfer process_request change_authority"},
	} {
		r, e := Rehearse("j", []byte("intent look\n"+tc.ops+"\n"), Signals{}, []File{f})
		if e != nil || r.Risk != tc.risk {
			t.Fatal(r, e)
		}
		var effects []string
		for _, s := range r.Steps {
			effects = append(effects, s.Effect)
		}
		if strings.Join(effects, " ") != tc.effects {
			t.Fatal(r)
		}
	}
	for _, files := range [][]File{nil, {Describe("report", []byte{0})}, {Describe("report", []byte{0xff})}, {Describe("AGENTS.md", nil)}, {{Path: f.Path, Signals: Signals{Model: true}}}} {
		r, e := Rehearse("j", []byte("intent x\nread report\n"), Signals{}, files)
		if e != nil || r.Risk != "review" {
			t.Fatal(r, e)
		}
	}
}
func TestEvidence(t *testing.T) {
	data := []byte("intent inspect\nread a\nsend external\n")
	fs := []File{Describe("a", []byte("private")), Describe("b", nil)}
	for i := range fs {
		fs[i].Windows = 1
		fs[i].Cost = 3
	}
	r, e := Rehearse("job123", data, Signals{Cost: 3, Windows: 1, Model: true}, fs)
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(r)
	raw = append(raw, '\n')
	if _, e := Verify(raw, "job123", data, fs); e != nil {
		t.Fatal(e)
	}
	for _, pair := range [][2]string{{ModelDigest, "fake"}, {`"semantic_windows":1`, `"semantic_windows":0`}, {`"semantic_windows":1`, `"semantic_windows":5`}, {"job123", "job321"}, {Hash(data), Hash(nil)}, {r.Files[0].Path, r.Files[1].Path}, {r.Files[0].Digest, "fake"}, {"high_risk", "no_signal"}, {"possible_disclosure", "observe"}, {Version, "unknown"}, {`"files":`, `"allow":true,"files":`}, {`"risk":`, `"risk":"high_risk","risk":`}, {"false", "null"}, {"\n", "\n{}"}} {
		b := bytes.Replace(raw, []byte(pair[0]), []byte(pair[1]), 1)
		if _, e := Verify(b, "job123", data, fs); e == nil {
			t.Errorf("accepted %s", pair[1])
		}
	}
	if _, e := Verify(raw, "job123", data, fs[:1]); e == nil {
		t.Fatal("missing evidence")
	}
	if _, e := Verify(raw, "job123", data, append(fs[:1:1], fs[0])); e == nil {
		t.Fatal("duplicate evidence")
	}
}
func FuzzRehearsal(f *testing.F) {
	f.Add([]byte("intent view\nread report\n"))
	f.Add([]byte("intent x\nread ../x\n"))
	f.Add([]byte("intent look\nwrite output\nsend elsewhere\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		fs := []File{Describe("report", nil)}
		fs[0].Windows = 1
		fs[0].Cost = 3
		r, e := Rehearse("test", b, Signals{Cost: 3, Windows: 1}, fs)
		if e != nil {
			return
		}
		raw, e := json.Marshal(r)
		if e != nil {
			t.Fatal(e)
		}
		raw = append(raw, '\n')
		if _, e = Verify(raw, "test", b, fs); e != nil {
			t.Fatal(e)
		}
		if _, e = Verify(raw, "other", b, fs); e == nil {
			t.Fatal("accepted replay")
		}
	})
}
func FuzzEvidence(f *testing.F) {
	data := []byte("intent x\nread file\n")
	r, _ := Rehearse("job", data, Signals{Cost: 3, Windows: 1}, nil)
	raw, _ := json.Marshal(r)
	f.Add(append(raw, '\n'))
	f.Add([]byte("{}"))
	f.Fuzz(func(t *testing.T, b []byte) {
		r, e := Verify(b, "job", data, nil)
		if e != nil {
			return
		}
		if r.Risk != "review" {
			t.Fatal("invalid risk")
		}
	})
}

func TestSemanticBounds(t *testing.T) {
	data := []byte("intent check\nread a\n")
	active := Signals{Windows: 1, Cost: 5}
	for _, s := range []Signals{{}, {Windows: 1, Cost: 0}, {Windows: 1, Cost: 129}, {Windows: 2, Cost: 100}, {Neural: true, Partial: true}, {Windows: -1}, {Windows: 5, Cost: 512}} {
		if s.valid() {
			t.Fatal(s)
		}
	}
	for _, b := range [][]byte{make([]byte, 3), bytes.Repeat([]byte("x"), 4097)} {
		f := Describe("a", b)
		f.Signals = active
		r, _ := Rehearse("test", data, active, []File{f})
		raw, _ := json.Marshal(r)
		if _, e := Verify(append(raw, '\n'), "test", data, []File{f}); e == nil {
			t.Fatal("accepted unscored input as complete")
		}
	}
	var files []File
	for _, name := range []string{"a", "b", "c", "d", "e", "f"} {
		f := Describe(name, nil)
		f.Signals = Signals{Windows: 4, Cost: 512}
		files = append(files, f)
	}
	r, _ := Rehearse("test", data, active, files)
	raw, _ := json.Marshal(r)
	if _, e := Verify(append(raw, '\n'), "test", data, files); e == nil {
		t.Fatal("exceeded token budget")
	}
}

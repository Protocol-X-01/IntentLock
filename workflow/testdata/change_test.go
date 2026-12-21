// Copyright 2026 Protocol-X.
package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func exampleChange(rel string) Change {
	h := strings.Repeat("1", 64)
	s := WorkflowScope{h, h, "user:alice", "doc:item", rel, h, h}
	p := Plan{h, "stage_change", Write, map[string]json.RawMessage{}}
	for k, v := range map[string]string{"object": s.Object, "version": h, "payload": h, "relation": rel} {
		p.Args[k], _ = json.Marshal(v)
	}
	return Change{s, p}
}
func TestChanges(t *testing.T) {
	for rel, want := range map[string]string{"edit": "revision", "update": "revision", "can_write": "revision", "create": "creation", "can_create": "creation", "comment": "comment", "can_comment": "comment"} {
		x := exampleChange(rel)
		b, _ := json.Marshal(x)
		got, ok := changeTrial(b)
		state, _ := json.Marshal(map[string][]string{"doc:item": {x.Scope.Version, want, x.Scope.Payload}})
		if !ok || got.TargetDigest != digestOf(state) || got.Action != Write {
			t.Fatal(rel)
		}
		for _, invalid := range [][]byte{append(b, ' '), append(b, b...), bytes.Replace(b, []byte("doc:item"), []byte("doc:other"), 1), bytes.Replace(b, []byte("user:alice"), []byte("user:*"), 1), bytes.Repeat([]byte(" "), 8193)} {
			if _, ok := changeTrial(invalid); ok {
				t.Fatal("accepted invalid")
			}
		}
		for _, key := range []string{"object", "relation", "payload", "version"} {
			y := exampleChange(rel)
			delete(y.Plan.Args, key)
			if _, ok := y.apply(); ok {
				t.Fatal(key)
			}
		}
	}
	for _, r := range []string{"", "admin", "owner", "can_delete", "*", "can_edit ", "can_edit\n", "write:all"} {
		if _, ok := exampleChange(r).apply(); ok {
			t.Fatal(r)
		}
	}
}
func TestWorkflowKeys(t *testing.T) {
	j := Journal{}
	j.Workflow = exampleChange("edit").Scope
	j.Scope.Principal = "alice"
	if !j.workflowValid() {
		t.Fatal("valid")
	}
	for _, p := range []*string{&j.Monitor, &j.Registry, &j.Authority, &j.Public, &j.Settlement, &j.Scope.Tool} {
		*p = j.Workflow.Verifier
		if j.workflowValid() {
			t.Fatal("shared authority")
		}
		*p = ""
	}
	j.Scope.Principal = "bob"
	if j.workflowValid() {
		t.Fatal("wrong principal")
	}
}
func FuzzChange(f *testing.F) {
	b, _ := json.Marshal(exampleChange("can_edit"))
	f.Add(b)
	f.Add([]byte("{}"))
	f.Add([]byte("null"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		got, ok := changeTrial(raw)
		if !ok {
			return
		}
		var x Change
		if json.Unmarshal(raw, &x) != nil {
			t.Fatal("decode")
		}
		p, _ := json.Marshal(x.Plan)
		enc, _ := json.Marshal(x)
		if !bytes.Equal(raw, enc) || len(raw) > 8192 || got.Action != Write || got.PlanDigest != digestOf(p) || !validHex(got.TargetDigest, 32) || x.Plan.Tool != "stage_change" || len(x.Plan.Args) != 4 || operation(x.Scope.Relation) == "" {
			t.Fatal("unexpected effect")
		}
	})
}

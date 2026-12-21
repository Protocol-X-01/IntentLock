// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"encoding/json"
	"strings"
)

// Only opaque proposal data reaches the worker. No signatures, user text or credentials.
type Batch struct {
	Task, Origin string
	Steps        []WorkflowScope
}

func digestJSON(v any) string { b, _ := json.Marshal(v); return digestOf(b) }
func nonzero(s string) bool   { return hexDigest.MatchString(s) && s != strings.Repeat("0", 64) }
func (s WorkflowScope) plan(task string) Plan {
	a := map[string]json.RawMessage{}
	for k, v := range map[string]string{"object": s.Object, "relation": s.Relation, "payload": s.Payload, "version": s.Version} {
		a[k], _ = json.Marshal(v)
	}
	return Plan{task, "stage_change", Write, a}
}
func (b Batch) apply() (Effect, bool) {
	if len(b.Steps) < 1 || len(b.Steps) > 6 || !nonzero(b.Task) || !nonzero(b.Origin) {
		return Effect{}, false
	}
	first := b.Steps[0]
	pending := map[string]string{}
	chain := digestJSON([]string{"IntentLock/G11/pending/v1", b.Task, b.Origin})
	for _, s := range b.Steps {
		if !s.valid() || s.Policy != first.Policy || s.Verifier != first.Verifier || s.Subject != first.Subject {
			return Effect{}, false
		}
		if prior, ok := pending[s.Object]; ok && (s.Version != prior || operation(s.Relation) == "creation") {
			return Effect{}, false
		}
		pending[s.Object] = digestJSON([]string{s.Version, s.Relation, s.Payload})
		chain = digestJSON([]string{chain, s.Object, pending[s.Object]})
	}
	return Effect{digestJSON(b), chain, Write}, true
}
func batchTrial(raw []byte) (Effect, bool) {
	var b Batch
	if len(raw) > 8192 || !canonical(raw, &b) {
		return Effect{}, false
	}
	return b.apply()
}
func (c checkpoint) chainValid() bool {
	if c.Reconciled == "" {
		if c.FinalEvent != "" || c.LeaseStart != 0 || c.NotAfter != 0 {
			return false
		}
	} else if !nonzero(c.FinalEvent) || c.LeaseStart <= 0 || c.NotAfter <= c.LeaseStart || c.NotAfter-c.LeaseStart > 120 {
		return false
	}
	if c.Count == 0 {
		return c.Approval == "" && c.Prefix == "" && !c.Stopped && c.Reconciled == ""
	}
	if c.Stopped {
		return true
	}
	return nonzero(c.Approval) && nonzero(c.Prefix) && c.Count <= 7 && uint64(len(c.Events)) == c.Count && (c.Reconciled == "" || c.Reconciled == c.Prefix)
}

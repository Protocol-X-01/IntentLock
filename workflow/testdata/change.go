// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"encoding/json"
	"regexp"
	"strings"
)

type WorkflowScope struct{ Verifier, Policy, Subject, Object, Relation, Version, Payload string }
type Change struct {
	Scope WorkflowScope
	Plan  Plan
}

var objectName = regexp.MustCompile("^[a-z][a-z0-9_]{0,47}:[A-Za-z0-9_-]{1,96}$")

func operation(rel string) string {
	switch rel {
	case "edit", "can_edit", "update", "can_update", "write", "can_write":
		return "revision"
	case "create", "can_create":
		return "creation"
	case "comment", "can_comment":
		return "comment"
	}
	return ""
}
func (s WorkflowScope) valid() bool {
	for _, d := range []string{s.Verifier, s.Policy, s.Version, s.Payload} {
		if !hexDigest.MatchString(d) || d == strings.Repeat("0", 64) {
			return false
		}
	}
	return objectName.MatchString(s.Object) && strings.HasPrefix(s.Subject, "user:") && actor.MatchString(strings.TrimPrefix(s.Subject, "user:")) && operation(s.Relation) != ""
}

// Append a proposal to an isolated pending queue. No object contents or identifiers are executed.
func (x Change) apply() (Effect, bool) {
	s, p := x.Scope, x.Plan
	a := arguments(p.Args)
	if !s.valid() || p.Tool != "stage_change" || p.Action != Write || !hexDigest.MatchString(p.Task) || len(a) != 4 || a.text("object") != s.Object || a.text("relation") != s.Relation || a.text("payload") != s.Payload || a.text("version") != s.Version {
		return Effect{}, false
	}
	pending := map[string][]string{}
	pending[s.Object] = append(pending[s.Object], s.Version, operation(s.Relation), s.Payload)
	state, _ := json.Marshal(pending)
	raw, e := json.Marshal(p)
	if e != nil {
		return Effect{}, false
	}
	return Effect{digestOf(raw), digestOf(state), Write}, true
}
func changeTrial(b []byte) (Effect, bool) {
	var x Change
	if len(b) > 8192 || !canonical(b, &x) {
		return Effect{}, false
	}
	return x.apply()
}

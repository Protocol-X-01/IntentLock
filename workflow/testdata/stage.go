// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"context"
	"encoding/json"
	"path/filepath"
	"time"
)

type Decision struct {
	Event, Resource, Policy, Subject, Object, Relation string
	Allowed                                            bool
	Issued, Expires                                    int64
}
type Consent struct {
	Decision, Event, Plan, Task, Effect string
	Issued, Expires                     int64
}

func (j *Journal) workflowValid() bool {
	s := j.Workflow
	if s == (WorkflowScope{}) {
		return true
	}
	return s.valid() && s.Subject == "user:"+j.Scope.Principal && j.Scope.Tool == "" && j.Settlement == "" && s.Verifier != j.Monitor && s.Verifier != j.Authority && s.Verifier != j.Public && s.Verifier != j.Registry
}
func (j *Journal) stage(ctx context.Context, file string, raw []byte, m envelope, c *checkpoint, d verdict, resource string) (outcome, int64) {
	r := outcome{verdict: d, Queue: "manual_review", Trial: "not_eligible"}
	r.Review = true
	s := j.Workflow
	if !s.valid() || c.Restricted || c.Reconciled != "" || c.Flow != Business || d.Incomplete || !d.Review || d.Reason != "prior_action_hint" || m.Facts.Partial {
		return r, 0
	}
	// A prior hint can mask a higher-risk pivot in the behavioural reason.
	for _, v := range c.Events {
		if v.Index < d.Index && v.Action&effects != 0 {
			return r, 0
		}
	}
	r.Trial = "unverified"
	plan, e := readPrivate(file+".plan", 8192)
	if e != nil || hash(plan) != m.PlanDigest {
		return r, 0
	}
	p, ok := decodePlan(plan)
	if !ok || p.Task != j.Scope.Task {
		return r, 0
	}
	x := Change{s, p}
	effect, ok := x.apply()
	if !ok || effect.PlanDigest != m.PlanDigest {
		return r, 0
	}
	var a Attestation
	signed, e := signedFile(file+".resource", j.Registry, "resource", &a)
	if e != nil || hash(signed) != resource {
		return r, 0
	}
	var v Decision
	proof, e := signedFile(file+".decision", s.Verifier, "decision", &v)
	now := time.Now().Unix()
	if e != nil || !fresh(v.Issued, v.Expires, now) || v.Issued < a.Issued || !v.Allowed || v.Event != hash(raw) || v.Resource != resource || v.Policy != s.Policy || v.Subject != s.Subject || v.Object != s.Object || v.Relation != s.Relation {
		return r, 0
	}
	var g Consent
	consent, e := signedFile(file+".consent", j.Authority, "consent", &g)
	if e != nil || !fresh(g.Issued, g.Expires, now) || g.Issued < v.Issued || g.Decision != hash(proof) || g.Event != v.Event || g.Plan != m.PlanDigest || g.Task != p.Task || g.Effect != effect.TargetDigest {
		return r, 0
	}
	deadline := min(v.Expires, g.Expires, a.Expires)
	input, _ := json.Marshal(x)
	r.Trial = "unavailable"
	job, e := trial(ctx, filepath.Dir(j.exe), j.Outbox, input, effect)
	if e != nil || time.Now().Unix() >= deadline {
		return r, 0
	}
	r.Queue = "workflow_review"
	r.Trial = "pending_change_matched"
	r.Job = job
	r.Binding = hash(consent)
	c.Reconciled = r.Binding
	return r, deadline
}

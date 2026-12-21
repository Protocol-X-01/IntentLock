// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"context"
	"encoding/json"

	"path/filepath"
	"time"
)

type Route struct {
	User, Revoker, Status, Source string
	Steps                         []WorkflowScope
}
type Approval struct {
	Profile, Tenant, Principal, Task, Source string
	Steps                                    []WorkflowScope
	Approved                                 bool
	Issued, Expires                          int64
}
type Ticket struct {
	Event, Resource, Approval, Previous, Prefix string
	Allowed                                     bool
	Issued, Expires                             int64
}

func (p profile) routeValid() bool {
	r := p.Route
	if p.Workflow != (WorkflowScope{}) || p.Settlement != "" || p.Scope.Tool != "" || !absolute(r.Status) || r.Status == p.Outbox || r.Status == p.Key || len(r.Steps) < 2 || len(r.Steps) > 6 || !safePath(r.Source) || filepath.Dir(r.Source) != "/shared" || !file.MatchString(filepath.Base(r.Source)) {
		return false
	}
	first := r.Steps[0]
	if first.Subject != "user:"+p.Scope.Principal {
		return false
	}
	seen := map[string]bool{}
	for _, k := range []string{p.Public, p.Monitor, p.Registry, p.Authority, first.Verifier, r.User, r.Revoker} {
		if !nonzero(k) || seen[k] {
			return false
		}
		seen[k] = true
	}
	_, ok := (Batch{p.Scope.Task, hash([]byte(r.Source)), r.Steps}).apply()
	return ok
}
func (j *Journal) authorize(file string, m envelope, event, resource string, c *checkpoint, change bool, d verdict) (Batch, Effect, liveGate, int64, bool) {
	var zero Batch
	fail := func() (Batch, Effect, liveGate, int64, bool) { return zero, Effect{}, liveGate{}, 0, false }
	r := j.Route
	n := int(m.Index) - 1
	if c.Stopped || c.Reconciled != "" || c.Restricted || c.Flow != Business || d.Incomplete || uint64(len(c.Events)) != m.Index || n < 0 || n > len(r.Steps) || m.Facts.Partial || m.Facts.Novel {
		return fail()
	}
	var a Approval
	b, e := signedFile(file+".approval", r.User, "approval", &a)
	now := time.Now().Unix()
	if e != nil || !a.Approved || a.Profile != m.Profile || a.Tenant != j.Tenant || a.Principal != j.Scope.Principal || a.Task != j.Scope.Task || a.Source != r.Source || digestJSON(a.Steps) != digestJSON(r.Steps) || a.Issued <= 0 || a.Issued > m.Issued || a.Expires <= now || a.Expires-a.Issued > 86400 {
		return fail()
	}
	approval := hash(b)
	batch := Batch{a.Task, hash([]byte(r.Source)), r.Steps[:n]}
	effect := Effect{TargetDigest: digestJSON([]string{"IntentLock/G11/pending/v1", batch.Task, batch.Origin})}
	if n == 0 {
		plan := Plan{a.Task, "read_file", Sensitive, map[string]json.RawMessage{}}
		plan.Args["path"], _ = json.Marshal(r.Source)
		if change || m.PlanDigest != digestJSON(plan) || m.Facts.Hints != Write {
			return fail()
		}
	} else {
		if !change || m.Facts.Hints != 0 || !d.Review || d.Reason != "prior_action_hint" || d.Source != 1 || c.Approval != approval || digestJSON(r.Steps[n-1].plan(a.Task)) != m.PlanDigest {
			return fail()
		}
		if n == len(r.Steps) {
			distinct := false
			for _, v := range c.Events[1:] {
				distinct = distinct || v.Session != c.Events[0].Session
			}
			if !distinct {
				return fail()
			}
		}
		if n > 1 {
			prev := batch
			prev.Steps = prev.Steps[:n-1]
			prior, ok := prev.apply()
			if !ok {
				return fail()
			}
			effect = prior
		}
		if c.Prefix != effect.TargetDigest {
			return fail()
		}
		var ok bool
		effect, ok = batch.apply()
		if !ok {
			return fail()
		}
	}
	var t, u Ticket
	proof, e := signedFile(file+".permit", r.Steps[0].Verifier, "permit", &t)
	copy, e2 := signedFile(file+".mandate", j.Authority, "mandate", &u)
	if e != nil || e2 != nil || hash(proof) != hash(copy) || !t.Allowed || t.Event != event || t.Approval != approval || t.Resource != resource || t.Previous != c.Prefix || t.Prefix != effect.TargetDigest || t.Issued < m.Issued || !fresh(t.Issued, t.Expires, now) {
		return fail()
	}
	gate := liveGate{r.Status, r.Revoker, m.Profile, approval, event, t.Issued}
	if !gate.active() {
		return fail()
	}
	return batch, effect, gate, min(t.Expires, a.Expires), true
}
func (j *Journal) finish(ctx context.Context, file string, raw []byte, m envelope, c *checkpoint, d verdict, resource string, deadline int64, reason string, change bool) error {
	out := outcome{verdict: d, Resource: resource, Queue: "manual_review", Trial: "unverified", Policy: reason}
	out.Review = true
	var gate liveGate
	ok := false
	if reason != "" {
		out.Trial = "policy_hold"
	} else {
		var batch Batch
		var effect Effect
		var until int64
		batch, effect, gate, until, ok = j.authorize(file, m, hash(raw), resource, c, change, d)
		if ok {
			deadline = min(deadline, until)
			if change {
				input, _ := json.Marshal(batch)
				job, e := trial(ctx, filepath.Dir(j.exe), j.Outbox, input, effect)
				ok = e == nil
				if ok {
					out.Job = job
				} else {
					out.Trial = "unavailable"
				}
			}
			ok = ok && time.Now().Unix() < deadline && gate.active()
			if ok {
				c.Approval = gate.approval
				c.Prefix = effect.TargetDigest
				out.Binding = c.Prefix
				out.Trial = "pending_sequence"
				if len(batch.Steps) == len(j.Route.Steps) {
					c.Reconciled = c.Prefix
					c.FinalEvent = gate.event
					c.NotAfter = deadline
					c.LeaseStart = gate.issued
					out.Trial = "sequence_matched"
					out.Queue = "workflow_review"
				}
			}
		}
	}
	if !ok {
		c.Stopped = true
	}
	audit, _ := json.Marshal(out)
	c.Audit = hash(append(raw, audit...))
	var e error
	out.Receipt, e = j.commit(ctx, c)
	if e != nil {
		return errClosed
	}
	// A committed candidate is never sufficient. Serialize final release against revocation.
	if ok {
		lock, e := gate.check()
		if e != nil {
			return errClosed
		}
		defer lock.Close()
	}
	if ctx.Err() != nil || time.Now().Unix() >= deadline {
		return errClosed
	}
	return emit(out)
}

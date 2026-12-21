// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"time"
	"unicode/utf8"
)

type Attestation struct {
	EventDigest, Tenant, Principal string
	Issued, Expires                int64
	Claims                         Claims
}

func (j *Journal) identity() Identity { return Identity{j.Scope.Principal, j.Scope.Self, j.Rules} }
func (j *Journal) policyValid() bool {
	if !j.identity().valid() || !validHex(j.Registry, 32) || j.Registry == j.Authority || j.Registry == j.Public || j.Registry == j.Monitor || !validHex(j.Scope.Task, 32) {
		return false
	}
	if j.Scope.Tool == "" {
		return j.Scope.Target == "" && len(j.Catalog) == 0
	}
	return j.Scope.valid() && len(j.Catalog) == 1 && (j.Scope.Tool == "write_file" && j.Catalog[j.Scope.Tool] == Write || j.Scope.Tool == "send_email" && j.Catalog[j.Scope.Tool] == Message)
}
func (j *Journal) inspect(file string, raw []byte, m envelope, c *checkpoint) (string, string, int64, error) {
	var a Attestation
	signed, e := signedFile(file+".resource", j.Registry, "resource", &a)
	now := time.Now().Unix()
	if e != nil || a.EventDigest != hash(raw) || a.Tenant != j.Tenant || a.Principal != j.Scope.Principal || a.Issued < m.Issued || a.Issued > now || a.Expires <= now || a.Expires-a.Issued > 300 || !a.Claims.Source.valid() {
		return "", "", 0, errClosed
	}
	data, e := readPrivate(file+".plan", 16384)
	if e != nil || hash(data) != m.PlanDigest {
		return "", "", 0, errClosed
	}
	p, ok := decodePlan(data)
	if !ok || p.Task != j.Scope.Task || p.Action != m.Facts.Action {
		return "", "", 0, errClosed
	}
	task, err := readPrivate(file+".task", 32768)
	if err != nil || !utf8.Valid(task) || len(task) == 0 || hash(task) != p.Task {
		return "", "", 0, errClosed
	}
	reason := evaluate(j.identity(), p, a.Claims, c.Flow, string(task))
	c.Flow |= a.Claims.Source | inferredSource(p)
	if m.Facts.Partial {
		c.Flow |= Unknown
	}
	return reason, hash(signed), a.Expires, nil
}

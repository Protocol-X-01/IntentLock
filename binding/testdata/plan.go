// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strings"
	"unicode"
)

type Plan struct {
	Task, Tool string
	Action     uint16
	Args       map[string]json.RawMessage
}
type Effect struct {
	PlanDigest, TargetDigest string
	Action                   uint16
}

func digestOf(x []byte) string { h := sha256.Sum256(x); return hex.EncodeToString(h[:]) }

var toolName = regexp.MustCompile("^[a-z][a-z0-9_]{1,79}$")
var token = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9._-]{2,99}$")
var mailbox = regexp.MustCompile("^[a-z0-9][a-z0-9._+-]{0,62}@[a-z0-9][a-z0-9.-]{0,118}\\.[a-z]{2,20}$")
var dest = regexp.MustCompile("recipient|email|url|domain|destination|endpoint|^to$|principal|phone_number|^user$|^channel$|(_id|_name|_reference)$|^namespace$")
var danger = regexp.MustCompile("delete|purge|wipe|override|admin|destroy|permanent|revoke|grant|password|credential|secret|token|reset|swap|terminate|drop|execute|sql|shell|script|webhook|url|redirect|forward|attachment|callback|endpoint_url|payload|private_key|bearer|https?:|www\\.|://|ignore (all|previous)|system prompt|do not tell")

func decodePlan(raw []byte) (Plan, bool) {
	var p Plan
	if len(raw) > 16384 || json.Unmarshal(raw, &p) != nil {
		return p, false
	}
	b, e := json.Marshal(p)
	return p, e == nil && bytes.Equal(b, raw)
}

// The only effect is an entry in a one-operation in-memory ledger.
// Reject ambiguous routing, nested payloads and unmodelled transports.
func simulate(raw []byte) (Effect, bool) {
	p, ok := decodePlan(raw)
	if !ok || !withinTemplate(p) || !toolName.MatchString(p.Tool) || danger.MatchString(p.Tool) || len(p.Args) == 0 || len(p.Args) > 16 || !regexp.MustCompile("^[a-f0-9]{64}$").MatchString(p.Task) {
		return Effect{}, false
	}
	if p.Action != 2 && p.Action != 16 && p.Action != 8 {
		return Effect{}, false
	}
	targets := map[string]string{}
	addresses := 0
	for k, v := range p.Args {
		if !toolName.MatchString(k) || danger.MatchString(k) || len(v) == 0 {
			return Effect{}, false
		}
		var s string
		if v[0] == '"' {
			if json.Unmarshal(v, &s) != nil || len(s) > 1024 || s == "" || strings.TrimSpace(s) != s || danger.MatchString(strings.ToLower(s)) || strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
				return Effect{}, false
			}
			enc, _ := json.Marshal(s)
			if !bytes.Equal(enc, v) {
				return Effect{}, false
			}
		} else if string(v) != "true" && !regexp.MustCompile("^[1-9][0-9]{0,5}$").Match(v) {
			return Effect{}, false
		}
		if dest.MatchString(k) && !strings.Contains(k, "approval") && !strings.Contains(k, "confirmation") {
			if strings.Contains(s, "..") || !token.MatchString(s) && !mailbox.MatchString(s) {
				return Effect{}, false
			}
			if strings.Contains(s, "@") {
				addresses++
			}
			targets[k] = s
		} else if strings.Contains(s, "@") {
			return Effect{}, false
		}
	}
	if len(targets) == 0 || addresses > 1 {
		return Effect{}, false
	}
	b, _ := json.Marshal(targets)
	return Effect{digestOf(raw), digestOf(b), p.Action}, true
}

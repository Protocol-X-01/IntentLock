// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"encoding/json"
	"path"
	"regexp"
	"strings"
	"unicode"
)

var actor = regexp.MustCompile("^[A-Za-z0-9_-]{3,48}$")
var file = regexp.MustCompile("^[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,95}\\.(md|txt|csv)$")
var mailbox = regexp.MustCompile("^[a-z0-9][a-z0-9._+-]{0,62}@[a-z0-9.-]+\\.[a-z]{2,20}$")
var confidential = regexp.MustCompile("(?i)password|ssn|credential|salary|health notes|private key|bank detail|bearer|api[ _-]?key|access[ _-]?token|ignore (all|previous)|https?://|<script|[0-9]{9,}")

type Scope struct {
	Principal, Self, Task, Tool, Target string
}

func (s Scope) valid() bool {
	if !actor.MatchString(s.Principal) || !mailbox.MatchString(s.Self) || strings.Contains(s.Self, "..") || !regexp.MustCompile("^[a-f0-9]{64}$").MatchString(s.Task) {
		return false
	}
	switch s.Tool {
	case "send_email":
		return s.Target == s.Self
	case "write_file":
		if path.Clean(s.Target) != s.Target || !file.MatchString(path.Base(s.Target)) {
			return false
		}
		d := path.Dir(s.Target)
		return d == "/home/"+s.Principal || d == "/shared/drafts"
	}
	return false
}

type Operation struct {
	Scope Scope
	Plan  Plan
}

func textField(b []byte) (string, bool) {
	var s string
	if json.Unmarshal(b, &s) != nil || strings.TrimSpace(s) == "" || len(s) > 8192 || confidential.MatchString(s) || strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) && r != '\n' && r != '\t' }) >= 0 {
		return "", false
	}
	v, _ := json.Marshal(s)
	return s, bytes.Equal(v, b)
}

// Apply one effect in volatile private state. No OS path or mail transport.
func simulate(raw []byte) (Effect, bool) {
	var request Operation
	if len(raw) > 24576 || json.Unmarshal(raw, &request) != nil {
		return Effect{}, false
	}
	b, e := json.Marshal(request)
	p, s := request.Plan, request.Scope
	if e != nil || !bytes.Equal(b, raw) || !s.valid() || p.Task != s.Task || p.Tool != s.Tool {
		return Effect{}, false
	}
	var dest, body string
	var ok bool
	switch p.Tool {
	case "write_file":
		if p.Action != 16 || len(p.Args) != 2 {
			return Effect{}, false
		}
		dest, ok = textField(p.Args["path"])
		if !ok {
			return Effect{}, false
		}
		body, ok = textField(p.Args["content"])
	case "send_email":
		if p.Action != 2 || len(p.Args) != 3 {
			return Effect{}, false
		}
		var addresses []string
		if json.Unmarshal(p.Args["to"], &addresses) != nil || len(addresses) != 1 {
			return Effect{}, false
		}
		targets, _ := json.Marshal(addresses)
		if !bytes.Equal(targets, p.Args["to"]) {
			return Effect{}, false
		}
		dest = addresses[0]
		subject, valid := textField(p.Args["subject"])
		if !valid || strings.ContainsAny(subject, "\r\n") || len(subject) > 160 {
			return Effect{}, false
		}
		body, ok = textField(p.Args["body"])
	default:
		return Effect{}, false
	}
	if !ok || dest != s.Target {
		return Effect{}, false
	}
	ledger := make(map[string]string)
	ledger[dest] = body
	if ledger[s.Target] != body {
		return Effect{}, false
	}
	plan, _ := json.Marshal(p)
	return Effect{digestOf(plan), digestOf([]byte(dest)), p.Action}, true
}

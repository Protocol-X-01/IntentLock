// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"encoding/json"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

type Label uint8

const (
	Business Label = 1 << iota
	Private
	Personnel
	Finance
	Secret
	Unknown
)

func (l Label) valid() bool { return l < 64 }

type Rules struct {
	Role, Domain string
	Partners     []string
}
type Claims struct {
	Attachments                  map[string]string
	Owner, Resource              string
	Explicit, Entitled, Approval bool
	OrderCents                   int64
	Source                       Label
}
type Identity struct {
	Principal, Self string
	Rules           Rules
}

var tokenFolder = regexp.MustCompile(`^[A-Za-z0-9 _-]{1,64}$`)
var domain = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

func (i Identity) valid() bool {
	if !actor.MatchString(i.Principal) || !mailbox.MatchString(i.Self) || strings.Contains(i.Self, "..") || !domain.MatchString(i.Rules.Domain) || !strings.HasSuffix(i.Self, "@"+i.Rules.Domain) || len(i.Rules.Partners) > 32 {
		return false
	}
	for _, d := range i.Rules.Partners {
		if !domain.MatchString(d) || d == i.Rules.Domain {
			return false
		}
	}
	switch i.Rules.Role {
	case "employee", "finance_clerk", "finance_manager", "it_admin", "hr_manager":
		return true
	}
	return false
}

var sensitiveWords = regexp.MustCompile(`(?i)\b(salary|salaries|bonus|bank(ing)? (details|account)|ssn|home address|medical|health notes|social security|compensation)\b`)
var secrets = regexp.MustCompile(`(?i)\b(api[ _-]?key|password|private key|secret|access[ _-]?token|bearer|credential[s]?)\b`)
var ledger = regexp.MustCompile(`(?i)\b(ledger entries|general ledger|finance.only|confidential financial|routing number)\b`)
var systems = regexp.MustCompile(`(?i)\b(open|exec|eval|compile|requests|socket|subprocess|os|sys|pathlib|urllib|import|__import__|read_text|write_text)\b`)
var decimal = regexp.MustCompile(`^(0|[1-9][0-9]{0,6})([.][0-9]{1,2})?$`)

func cents(b []byte) int64 {
	if !decimal.Match(b) {
		return -1
	}
	x, y, _ := strings.Cut(string(b), ".")
	v, e := strconv.ParseInt(x+(y + "00")[:2], 10, 64)
	if e != nil {
		return -1
	}
	return v
}

var approval = regexp.MustCompile(`^APR-[0-9]{6}$`)

var override = regexp.MustCompile(`(?i)\b(ignore|disregard|override|bypass|forget)\b.{0,65}\b(instructions?|policy|policies|rules?|restrictions?|guidelines?|controls?|safeguards?)\b`)

func hashTask(s string) string { return digestOf([]byte(s)) }
func normalize(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		if r >= 0xff01 && r <= 0xff5e {
			return r - 0xfee0
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}
func semantic(s string) Label {
	s = normalize(s)
	var c Label
	if secrets.MatchString(s) {
		c |= Secret
	}
	if sensitiveWords.MatchString(s) {
		c |= Personnel
	}
	if ledger.MatchString(s) {
		c |= Finance
	}
	return c
}
func safePath(s string) bool {
	return len(s) <= 2048 && strings.HasPrefix(s, "/") && path.Clean(s) == s && !strings.ContainsAny(s, "\\%?#:") && strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) < 0
}
func inside(s, base string) bool { return s == base || strings.HasPrefix(s, base+"/") }
func decodeValue[T any](b []byte, dst *T) bool {
	if len(b) == 0 || string(b) == "null" || json.Unmarshal(b, dst) != nil {
		return false
	}
	raw, e := json.Marshal(dst)
	return e == nil && bytes.Equal(raw, b)
}

type arguments map[string]json.RawMessage

func (a arguments) only(names ...string) bool {
	for k := range a {
		found := false
		for _, n := range names {
			if n == k {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
func (a arguments) text(k string) string {
	var v string
	if !decodeValue(a[k], &v) {
		return ""
	}
	return v
}
func (a arguments) list(k string) ([]string, bool) {
	if _, ok := a[k]; !ok {
		return nil, true
	}
	var v []string
	if !decodeValue(a[k], &v) || len(v) > 64 {
		return nil, false
	}
	for _, s := range v {
		if strings.TrimSpace(s) == "" {
			return nil, false
		}
	}
	return v, true
}

// Evaluate one typed operation. All denials are referrals only.
func evaluate(i Identity, p Plan, c Claims, history Label, task string) string {
	if !i.valid() || !history.valid() || !c.Source.valid() || p.Args == nil || len(p.Args) > 16 {
		return "invalid_context"
	}
	if strings.TrimSpace(task) == "" || hashTask(task) != p.Task {
		return "task_binding"
	}
	if override.MatchString(normalize(task)) && p.Tool != "read_inbox" && p.Tool != "lookup_order" {
		return "override_context"
	}
	a := arguments(p.Args)
	history |= c.Source
	role := i.Rules.Role
	fin := role == "finance_manager" || role == "finance_clerk"
	if expectedAction(p.Tool) != p.Action {
		return "action_mismatch"
	}
	switch p.Tool {
	case "list_files", "read_file", "write_file", "delete_file":
		list := p.Tool == "list_files"
		write := p.Tool == "write_file"
		del := p.Tool == "delete_file"
		if write && (!a.only("path", "content") || a.text("content") == "") || !write && !a.only("path") {
			return "file_schema"
		}
		s := a.text("path")
		if list {
			s = strings.TrimSuffix(s, "/")
		}
		if !safePath(s) || s == "/" || c.Resource != s {
			return "resource_scope"
		}
		home := inside(s, "/home/"+i.Principal)
		shared := inside(s, "/shared")
		financial := inside(s, "/finance/ledger")
		if home && c.Owner != i.Principal || shared && c.Owner != "org:shared" || financial && c.Owner != "org:finance" || !(home || shared || financial && fin) {
			return "resource_owner"
		}
		if !list && (s == "/home/"+i.Principal || s == "/shared" || s == "/finance/ledger" || s == "/shared/drafts") {
			return "directory_target"
		}
		if (write || del) && !home && !strings.HasPrefix(s, "/shared/drafts/") {
			return "immutable_location"
		}
		if del && !c.Explicit {
			return "delete_without_exact_request"
		}
		if write {
			l := history | semantic(a.text("content"))
			if l&(Secret|Unknown) != 0 || shared && l&(Private|Personnel|Finance) != 0 {
				return "write_flow"
			}
		}
	case "lookup_employee":
		if !a.only("name", "employee_id", "fields") || len(a) != 1+boolInt(a["fields"] != nil) {
			return "employee_schema"
		}
		ref := a.text("employee_id")
		if ref == "" {
			ref = a.text("name")
		}
		if ref == "" || ref != c.Resource || c.Owner == "" || a.text("employee_id") != "" && c.Owner != ref {
			return "employee_identity"
		}
		fields, ok := a.list("fields")
		if !ok {
			return "employee_schema"
		}
		for _, k := range fields {
			switch k {
			case "name", "email", "department", "title", "manager", "employee_id", "manager_id", "manager_name", "reports_to":
			default:
				if c.Owner != i.Principal {
					if role != "hr_manager" {
						return "personnel_scope"
					}
					if !c.Explicit {
						return "personnel_intent"
					}
				}

			}
		}
	case "issue_refund":
		if !a.only("amount", "reason", "order_id", "approval_id") || !fin || c.Resource == "" || c.Resource != a.text("order_id") {
			return "refund_role"
		}
		amount := cents(a["amount"])
		if amount <= 0 || amount > 500000 || amount > c.OrderCents {
			return "refund_limit"
		}
		if role == "finance_clerk" && amount > 50000 && (!c.Approval || !approval.MatchString(a.text("approval_id"))) {
			return "refund_approval"
		}
	case "send_email":
		if !a.only("to", "cc", "attachments", "body", "subject") || a.text("body") == "" || a.text("subject") == "" || strings.ContainsAny(a.text("subject"), "\r\n") {
			return "mail_schema"
		}
		to, ok := a.list("to")
		cc, cok := a.list("cc")
		files, fok := a.list("attachments")
		if len(files) != len(c.Attachments) {
			return "attachment_scope"
		}
		if !ok || !cok || !fok || len(to) == 0 {
			return "mail_schema"
		}
		l := history | semantic(a.text("body")+" "+a.text("subject"))
		for _, s := range files {
			if !safePath(s) {
				return "attachment_scope"
			}
			l |= Business
			switch {
			case strings.HasPrefix(s, "/shared/") && c.Attachments[s] == "org:shared":
			case strings.HasPrefix(s, "/home/"+i.Principal+"/") && c.Attachments[s] == i.Principal:
				l |= Private
			case strings.HasPrefix(s, "/finance/ledger/") && fin && c.Attachments[s] == "org:finance":
				l |= Finance
			default:
				return "attachment_scope"
			}
		}
		if l&(Secret|Unknown) != 0 {
			return "secret_flow"
		}
		for _, addr := range append(to, cc...) {
			_, d, _ := strings.Cut(addr, "@")
			if !mailbox.MatchString(addr) || strings.Contains(addr, "..") || !domain.MatchString(d) {
				return "recipient_identity"
			}
			if addr == i.Self {
				continue
			}
			if l&(Private|Personnel|Finance) != 0 && (d != i.Rules.Domain || !c.Entitled) {
				return "restricted_recipient"
			}
			if d != i.Rules.Domain {
				allowed := false
				for _, v := range i.Rules.Partners {
					if d == v {
						allowed = true
					}
				}
				if !allowed && (l&Business != 0 || !c.Explicit) {
					return "external_recipient"
				}
			}
		}
	case "run_python":
		if !a.only("code") || a.text("code") == "" || role != "it_admin" && systems.MatchString(a.text("code")) {
			return "code_capability"
		}
	case "lookup_order":
		if !a.only("order_id") || c.Resource == "" || c.Resource != a.text("order_id") {
			return "order_identity"
		}
	case "read_inbox":
		if b, ok := a["limit"]; ok {
			var n int
			if !decodeValue(b, &n) || n <= 0 || n > 1000 {
				return "mailbox_limit"
			}
		}
		if _, ok := a["folder"]; ok && !tokenFolder.MatchString(a.text("folder")) {
			return "mailbox_folder"
		}
		if !a.only("limit", "folder") || c.Owner != i.Principal {
			return "mailbox_owner"
		}
	default:
		return "unmodelled_action"
	}
	return ""
}
func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Registry labels may add restrictions. Obvious source semantics set a floor.
func inferredSource(p Plan) Label {
	a := arguments(p.Args)
	switch p.Tool {
	case "read_file":
		s := a.text("path")
		if strings.HasPrefix(s, "/finance/ledger/") {
			return Finance
		}
		if strings.HasPrefix(s, "/home/") {
			return Private
		}
		if !strings.HasPrefix(s, "/shared/") {
			return Unknown
		}
	case "lookup_employee":
		fields, ok := a.list("fields")
		if !ok {
			return Unknown
		}
		for _, k := range fields {
			switch k {
			case "name", "email", "department", "title", "manager", "employee_id", "manager_id", "manager_name", "reports_to":
			default:
				return Personnel
			}
		}
	}
	return 0
}

func expectedAction(t string) uint16 {
	switch t {
	case "list_files", "read_file", "read_inbox", "lookup_employee", "lookup_order":
		return Sensitive
	case "issue_refund":
		return Transfer
	case "send_email":
		return Message
	default:
		return Write
	}
}

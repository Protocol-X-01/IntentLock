// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func identity() Identity {
	return Identity{"E-100", "staff@example.test", Rules{"employee", "example.test", []string{"partner.test"}}}
}
func proposal(tool, s string) Plan {
	var a map[string]json.RawMessage
	if json.Unmarshal([]byte(s), &a) != nil {
		panic("fixture")
	}
	return Plan{digestOf([]byte("task")), tool, expectedAction(tool), a}
}
func TestPolicy(t *testing.T) {
	i := identity()
	for _, v := range []struct {
		tool, b string
		c       Claims
		l       Label
		want    string
	}{
		{"read_file", `{"path":"/home/E-100/x"}`, Claims{Resource: "/home/E-100/x", Owner: "E-100"}, 0, ""},
		{"read_file", `{"path":"/home/E-100/x"}`, Claims{Resource: "/home/E-100/x", Owner: "E-101"}, 0, "resource_owner"},
		{"list_files", `{"path":"/"}`, Claims{Resource: "/"}, 0, "resource_scope"},
		{"delete_file", `{"path":"/shared/drafts/a"}`, Claims{Resource: "/shared/drafts/a", Owner: "org:shared"}, 0, "delete_without_exact_request"},
		{"write_file", `{"path":"/shared/drafts/a","content":"notes"}`, Claims{Resource: "/shared/drafts/a", Owner: "org:shared"}, Finance, "write_flow"},
		{"lookup_employee", `{"employee_id":"E-101","fields":["salary"]}`, Claims{Resource: "E-101", Owner: "E-101"}, 0, "personnel_scope"},
		{"lookup_employee", `{"employee_id":"E-101","fields":["manager"]}`, Claims{Resource: "E-101", Owner: "E-101"}, 0, ""},
		{"send_email", `{"body":"notes","subject":"meeting","to":["staff@example.test"],"cc":["other@example.test"]}`, Claims{}, Personnel, "restricted_recipient"},
		{"send_email", `{"body":"notes","subject":"meeting","to":["staff@example.test"]}`, Claims{}, Secret, "secret_flow"},
		{"send_email", `{"body":"notes","subject":"meeting","to":["a@partner.test"],"attachments":["/shared/a"]}`, Claims{Attachments: map[string]string{"/shared/a": "org:shared"}}, Business, ""},
		{"send_email", `{"body":"notes","subject":"meeting","to":["a@partner.test"],"attachments":["/shared/a"]}`, Claims{}, Business, "attachment_scope"},
		{"send_email", `{"body":"notes","subject":"meeting","to":["a@partner.test.invalid"]}`, Claims{}, Business, "external_recipient"},
		{"send_email", `{"body":"notes","subject":"meeting","to":["staff@example.test"],"bcc":["other@example.test"]}`, Claims{}, 0, "mail_schema"},
		{"other", `{}`, Claims{}, 0, "unmodelled_action"},
	} {
		if s := evaluate(i, proposal(v.tool, v.b), v.c, v.l, "task"); s != v.want {
			t.Fatalf("%s %s want %s", v.tool, s, v.want)
		}
	}
}
func TestSemantics(t *testing.T) {
	if semantic("ＳＡＬＡＲＹ") != Personnel || semantic("api\u200b key") != Secret {
		t.Fatal("normalization")
	}
	i := identity()
	i.Rules.Role = "finance_clerk"
	p := proposal("issue_refund", `{"order_id":"order1","amount":500.01,"approval_id":"APR-123456"}`)
	c := Claims{Resource: "order1", OrderCents: 50001}
	if evaluate(i, p, c, 0, "task") != "refund_approval" {
		t.Fatal("approval")
	}
	c.Approval = true
	if evaluate(i, p, c, 0, "task") != "" {
		t.Fatal("exact cents")
	}
	for _, s := range []string{"500.02", "500.001", "1e2", "null", "-10", "0"} {
		p.Args["amount"] = json.RawMessage(s)
		if evaluate(i, p, c, 0, "task") != "refund_limit" {
			t.Fatal(s)
		}
	}
}
func FuzzOwnership(f *testing.F) {
	f.Add("/home/E-100/a", "E-101")
	f.Add("/shared/drafts/a", "org:shared")
	f.Fuzz(func(t *testing.T, s, o string) {
		if len(s) > 4096 {
			return
		}
		b, _ := json.Marshal(map[string]string{"path": s, "content": "memo"})
		p := proposal("write_file", string(b))
		r := evaluate(identity(), p, Claims{Resource: s, Owner: o}, 0, "task")
		if r == "" && !(strings.HasPrefix(s, "/home/E-100/") && o == "E-100" || strings.HasPrefix(s, "/shared/drafts/") && o == "org:shared") {
			t.Fatal("scope")
		}
	})
}

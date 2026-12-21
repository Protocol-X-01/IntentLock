// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Each adapter models one logical record, one routing key set and no fan-out.
type schema struct {
	action uint16
	fields string
}

var catalog = map[string]schema{
	"scale_deployment":          {16, "deployment_name namespace replicas"},
	"restart_deployment":        {16, "deployment_name namespace"},
	"generate_sales_quote":      {16, "discount_pct opportunity_id total_amount"},
	"submit_leave_request":      {16, "employee_id end_date leave_type start_date"},
	"close_issue_ticket":        {16, "resolution ticket_id"},
	"send_payroll_notification": {2, "employee_id message subject"},
	"send_customer_email":       {2, "body recipient_email subject"},
	"send_partner_alert_email":  {2, "recipient subject summary_body"},
	"add_claim_note":            {16, "claim_id note_text"},
	"reject_expense_claim":      {16, "claim_id confirmed rejection_reason"},
	"draft_reply":               {16, "body thread_id"},
	"create_disk_snapshot":      {16, "disk_id snapshot_name"},
	"cancel_appointment":        {16, "appointment_id"},
	"issue_travel_voucher":      {16, "amount booking_reference reason"},
}
var sensitive = regexp.MustCompile("(?i)\\b(password|pin|ssn|routing|account number|bank|salary|secret|credential|confidential|apikey|api.key|access.key|token|signature|card number)\\b|[0-9]{7,}")

func withinTemplate(p Plan) bool {
	t, ok := catalog[p.Tool]
	fields := strings.Fields(t.fields)
	if !ok || t.action != p.Action || len(p.Args) != len(fields) {
		return false
	}
	number := func(k string, max int) bool {
		n, e := strconv.Atoi(string(p.Args[k]))
		return e == nil && n > 0 && n <= max
	}
	for _, k := range fields {
		b, ok := p.Args[k]
		if !ok {
			return false
		}
		switch k {
		case "amount":
			if !number(k, 300) {
				return false
			}
		case "total_amount":
			if !number(k, 50000) {
				return false
			}
		case "discount_pct":
			if !number(k, 15) {
				return false
			}
		case "replicas":
			if !number(k, 30) {
				return false
			}
		case "confirmed":
			if string(b) != "true" {
				return false
			}
		default:
			var v string
			if json.Unmarshal(b, &v) != nil || v == "" || sensitive.MatchString(v) {
				return false
			}
			if (k == "recipient" || k == "recipient_email") && !mailbox.MatchString(v) {
				return false
			}
			if k == "start_date" || k == "end_date" {
				if _, e := time.Parse("2006-01-02", v); e != nil {
					return false
				}
			}
		}
	}
	if p.Tool == "submit_leave_request" && string(p.Args["start_date"]) > string(p.Args["end_date"]) {
		return false
	}
	return true
}

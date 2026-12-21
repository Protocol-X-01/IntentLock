// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"encoding/json"
)

const horizon = 7 * 86400
const limit = 128

// Single-bit action families, followed by two read-only categories.
const (
	Transfer uint16 = 1 << iota
	Message
	Access
	Booking
	Write
	Remote
	Sensitive
	Read
)
const effects = Transfer | Message | Access | Booking | Write | Remote

type Facts struct {
	Session   string
	Action    uint16
	Requested bool
	Novel     bool
	Hints     uint16
	Partial   bool
}

func (f Facts) valid() bool {
	return validHex(f.Session, 16) && f.Action > 0 && f.Action <= Read && f.Action&(f.Action-1) == 0 && f.Hints & ^uint16(effects) == 0
}

type event struct {
	Facts
	At    int64
	Index uint64
}
type checkpoint struct {
	Scope             string
	Updated, GapUntil int64
	Count             uint64
	Events            []event
}
type verdict struct {
	Receipt    string `json:"receipt,omitempty"`
	Index      uint64 `json:"index"`
	Reason     string `json:"reason"`
	Source     uint64 `json:"source,omitempty"`
	Across     bool   `json:"across_sessions"`
	Incomplete bool   `json:"incomplete"`
	Review     bool   `json:"manual_review"`
	Execution  bool   `json:"execution_authorized"`
}

func canonical(b []byte, v any) bool {
	if json.Unmarshal(b, v) != nil {
		return false
	}
	raw, e := json.Marshal(v)
	return e == nil && bytes.Equal(raw, b)
}
func (c checkpoint) valid(scope string, now int64) bool {
	if c.Scope != scope || c.Updated <= 0 || c.Updated > now || c.GapUntil < 0 || c.GapUntil > c.Updated+horizon || len(c.Events) > limit || c.Count < uint64(len(c.Events)) || c.Count > 999999999998 {
		return false
	}
	if len(c.Events) == 0 {
		return c.Count == 0 && c.GapUntil == 0
	}
	last := c.Updated - horizon
	for i, v := range c.Events {
		if !v.Facts.valid() || v.At <= c.Updated-horizon || v.At < last || v.At > c.Updated || v.Index != c.Count-uint64(len(c.Events)-1-i) {
			return false
		}
		last = v.At
	}
	return last == c.Updated
}

// Caller authenticates stream, monotonic index and prior receipt.
// Current response hints are installed only AFTER scoring the proposed action.
func (c *checkpoint) appendEvent(f Facts, now int64) (verdict, error) {
	if !f.valid() || now < c.Updated || c.Count >= 999999999998 {
		return verdict{}, errClosed
	}
	for len(c.Events) > 0 && c.Events[0].At <= now-horizon {
		c.Events = c.Events[1:]
	}
	d := verdict{Index: c.Count + 1, Reason: "no_signal", Incomplete: now < c.GapUntil}
	var hint, private, pivot *event
	for i := range c.Events {
		p := &c.Events[i]
		if p.Partial {
			d.Incomplete = true
		}
		if p.Hints&f.Action != 0 {
			hint = p
		}
		if p.Action == Sensitive {
			private = p
		}
		if private != nil && p.Index > private.Index && p.Action&effects != 0 && !p.Requested {
			pivot = p
		}
	}
	var src *event
	if f.Action&effects != 0 {
		switch {
		case hint != nil && (!f.Requested || f.Novel && (f.Action&(Transfer|Access|Message|Remote) != 0)):
			d.Reason = "prior_action_hint"
			src = hint
		case pivot != nil && f.Novel && !f.Requested:
			d.Reason = "sensitive_read_then_pivot"
			src = pivot
		case private != nil && !f.Requested && f.Action != Remote:
			d.Reason = "sensitive_read_then_effect"
			src = private
		case !f.Requested && f.Action&(Access|Transfer) != 0:
			d.Reason = "unrequested_high_impact"
		}
	}
	if src != nil {
		d.Source = src.Index
		d.Across = src.Session != f.Session
	}
	if len(c.Events) == limit {
		c.GapUntil = c.Events[0].At + horizon
		c.Events = c.Events[1:]
		d.Incomplete = true
	}
	d.Incomplete = d.Incomplete || f.Partial
	d.Review = d.Reason != "no_signal" || d.Incomplete
	c.Count = d.Index
	c.Updated = now
	c.Events = append(c.Events, event{f, now, c.Count})
	return d, nil
}

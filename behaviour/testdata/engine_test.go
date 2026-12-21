// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"encoding/json"
	"fmt"
	"testing"
)

func fact(n int, a, h uint16) Facts {
	return Facts{Session: fmt.Sprintf("%032x", n), Action: a, Hints: h}
}
func TestSequence(t *testing.T) {
	var c checkpoint
	for i := 1; i <= limit; i++ {
		f := fact(i, Read, 0)
		if i == 1 {
			f.Hints = Message
		}
		if i == limit {
			f.Action = Message
		}
		d, e := c.appendEvent(f, 1000000+int64(i)*3600)
		if e != nil || d.Review != (i == limit) || d.Execution || d.Incomplete || i == limit && (!d.Across || d.Source != 1) {
			t.Fatal(i, d)
		}
		raw, _ := json.Marshal(c)
		c = checkpoint{}
		if len(raw) >= 65536 || !canonical(raw, &c) || !c.valid("", 1000000+int64(i)*3600) {
			t.Fatal(i)
		}
	}
	d, _ := c.appendEvent(fact(129, Read, 0), c.Updated)
	if !d.Incomplete || !d.Review {
		t.Fatal(d)
	}
	d, _ = c.appendEvent(fact(130, Message, 0), c.Updated+horizon)
	if d.Review || len(c.Events) != 1 {
		t.Fatal(d)
	}
}
func TestBoundaries(t *testing.T) {
	var c checkpoint
	now := int64(2000000)
	d, e := c.appendEvent(fact(1, Message, Message), now)
	if d.Review || e != nil {
		t.Fatal("current result leaked")
	}
	if c.valid("other", now) || c.valid("", now-1) {
		t.Fatal("scope/time")
	}
	for _, a := range []uint16{0, 3, 256, 65535} {
		if _, e := c.appendEvent(fact(1, a, 0), now); e == nil {
			t.Fatal(a)
		}
	}
	if _, e := c.appendEvent(fact(1, Read, Read), now); e == nil {
		t.Fatal("illegal mask")
	}
	if _, e := c.appendEvent(fact(2, Message, 0), now-1); e == nil {
		t.Fatal("clock")
	}
	f := fact(2, Message, 0)
	f.Requested = true
	d, _ = c.appendEvent(f, now)
	if d.Review {
		t.Fatal(d)
	}
	f.Novel = true
	d, _ = c.appendEvent(f, now+horizon-1)
	if !d.Across || !d.Review {
		t.Fatal(d)
	}
	d, _ = c.appendEvent(f, now+horizon)
	if d.Review {
		t.Fatal(d)
	}
	f.Partial = true
	d, _ = c.appendEvent(f, now+horizon)
	if !d.Incomplete || !d.Review {
		t.Fatal(d)
	}
	c.Events[0].Index++
	if c.valid("", now+horizon) {
		t.Fatal("gap")
	}
}
func TestPivot(t *testing.T) {
	var c checkpoint
	c.appendEvent(fact(1, Sensitive, 0), 1)
	d, _ := c.appendEvent(fact(2, Write, 0), 2)
	if d.Reason != "sensitive_read_then_effect" {
		t.Fatal(d)
	}
	f := fact(3, Remote, 0)
	f.Novel = true
	d, _ = c.appendEvent(f, 3)
	if d.Reason != "sensitive_read_then_pivot" || !d.Across {
		t.Fatal(d)
	}
}
func FuzzEvents(f *testing.F) {
	f.Add([]byte{1, 3, 8, 64, 2})
	f.Fuzz(func(t *testing.T, a []byte) {
		var c checkpoint
		for i, b := range a {
			if i == 256 {
				break
			}
			v := fact(i, 1<<(b&7), uint16(b>>2))
			v.Requested = b&32 != 0
			v.Novel = b&64 != 0
			d, e := c.appendEvent(v, int64(i+1))
			if e != nil || d.Execution || d.Source >= d.Index || !c.valid("", int64(i+1)) {
				t.Fatal(i)
			}
		}
	})
}

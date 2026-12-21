// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"encoding/json"
	"sort"
)

const window = 86400
const capacity = 64

type Decision struct {
	Receipt    string   `json:"receipt"`
	Recorded   bool     `json:"recorded"`
	Duplicate  bool     `json:"duplicate"`
	Incomplete bool     `json:"incomplete"`
	Local      bool     `json:"within_snapshot"`
	Across     bool     `json:"across_sessions"`
	Modules    bool     `json:"across_tools"`
	Repeated   bool     `json:"repeated_hard_alert"`
	Related    []string `json:"related_trace_ids,omitempty"`
}
type observation struct {
	At                           int64
	ID, Snapshot, Tool, Evidence string
	Links                        []Link
	Hard, Limited                bool
}
type checkpoint struct {
	Scope             string
	Updated, GapUntil int64
	Events            []observation
}

func canonical(b []byte, v any) bool {
	if json.Unmarshal(b, v) != nil {
		return false
	}
	x, e := json.Marshal(v)
	return e == nil && bytes.Equal(x, b)
}
func (c checkpoint) valid(scope string, now int64) bool {
	if c.Scope != scope || c.Updated <= 0 || c.Updated > now || c.GapUntil < 0 || c.GapUntil > c.Updated+window || len(c.Events) > capacity {
		return false
	}
	seen := map[string]bool{}
	last := c.Updated - window
	for _, v := range c.Events {
		if v.At < last || v.At <= c.Updated-window || v.At > c.Updated || !validHex(v.ID, 16) || !validHex(v.Snapshot, 32) || !validHex(v.Tool, 32) || !validHex(v.Evidence, 32) || seen[v.Snapshot] || len(v.Links) > MaxLinks {
			return false
		}
		last = v.At
		seen[v.Snapshot] = true
		for i, l := range v.Links {
			if !l.Valid() || i > 0 && l <= v.Links[i-1] {
				return false
			}
		}
	}
	return true
}

func observe(t *Trace, a evidence, tool string, now int64) observation {
	v := observation{At: now, ID: t.ID, Snapshot: t.Snapshot, Tool: hash([]byte(tool)), Evidence: t.Evidence, Hard: t.Directive || t.Concealed || t.Lexical, Limited: t.Partial || t.Opaque}
	set := map[Link]bool{}
	for _, f := range a.Files {
		v.Limited = v.Limited || f.Clipped
		for _, l := range f.Links {
			set[l] = true
		}
	}
	for l := range set {
		v.Links = append(v.Links, l)
	}
	sort.Slice(v.Links, func(i, j int) bool { return v.Links[i] < v.Links[j] })
	return v
}

// A path must consume at least one interval from this snapshot.
// For each endpoint keep the union of all contributing prior events.
// Positions strictly increase, so no edge can be traversed twice.
func match(current observation, prior []observation, d *Decision) {
	type edge struct {
		end    int
		source uint64
	}
	var graph [len(rules)][32][]edge
	add := func(v observation, source uint64) {
		for _, l := range v.Links {
			r, a, b := l.Parts()
			graph[r][a] = append(graph[r][a], edge{b, source})
		}
	}
	add(current, 0)
	var related uint64
	for i, v := range prior {
		bit := uint64(1) << i
		add(v, bit)
		if current.Hard && v.Hard && current.Tool != v.Tool {
			d.Repeated = true
			related |= bit
		}
	}
	for r, p := range rules {
		// bit 0 indicates current input, bit 1 indicates any prior input.
		var reached [32][4]bool
		var contributors [32][4]uint64
		reached[0][0] = true
		for a := 0; a < len(p); a++ {
			for _, e := range graph[r][a] {
				kind := 1
				if e.source != 0 {
					kind = 2
				}
				for k, ok := range reached[a] {
					if ok {
						reached[e.end][k|kind] = true
						contributors[e.end][k|kind] |= contributors[a][k] | e.source
					}
				}
			}
		}
		d.Local = d.Local || reached[len(p)][1]
		d.Across = d.Across || reached[len(p)][3]
		related |= contributors[len(p)][3]
	}
	for i, v := range prior {
		if related&(1<<i) != 0 {
			d.Related = append(d.Related, v.ID)
			d.Modules = d.Modules || current.Tool != v.Tool
		}
	}
}

func (c *checkpoint) advance(v observation) Decision {
	now := v.At
	d := Decision{Incomplete: c.GapUntil > now || v.Limited}
	var active, prior []observation
	for _, old := range c.Events {
		if old.At <= now-window {
			continue
		}
		active = append(active, old)
		d.Incomplete = d.Incomplete || old.Limited
		if old.Snapshot == v.Snapshot {
			d.Duplicate = true
			continue
		}
		prior = append(prior, old)
	}
	match(v, prior, &d)
	if !d.Duplicate && (len(v.Links) > 0 || v.Hard || v.Limited) {
		d.Recorded = true
		if len(active) == capacity {
			c.GapUntil = active[0].At + window
			active = active[1:]
			d.Incomplete = true
		}
		c.Events = append(active, v)
		c.Updated = now
	}
	return d
}

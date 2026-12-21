// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"intentlock/internal/evaluation"
	"intentlock/internal/semantic"
)

// Check every ordered subset of two to four pieces for small bundles.
// Larger bundles get ordered pairs and the two complete ordered streams.
// Do not allow bounded sampling to imply complete coverage.
func seams(pieces [][]byte) evaluation.Signals {
	var out evaluation.Signals
	depth := len(pieces)
	if depth > 4 {
		depth = 2
	}
	var walk func([]byte, uint32, int)
	walk = func(buf []byte, used uint32, n int) {
		if n >= 2 {
			out = merge(out, scan(buf))
		}
		if n == depth {
			return
		}
		for i, part := range pieces {
			bit := uint32(1) << i
			if used&bit == 0 {
				walk(append(buf, part...), used|bit, n+1)
			}
		}
	}
	walk(nil, 0, 0)
	return out
}
func correlate(model *semantic.Model, pieces, names [][]byte, remaining int) (*evaluation.Correlation, error) {
	c := &evaluation.Correlation{Limited: len(pieces) > 4}
	size := 0
	for i, b := range pieces {
		size += len(b) + len(names[i])
	}
	if size > 16384 || len(pieces) > 16 {
		c.Limited = true
		c.Fragments.Partial = true
		c.Documents.Partial = true
		return c, nil
	}
	for i, s := range []*evaluation.Signals{&c.Fragments, &c.Documents} {
		var sep []byte
		if i == 1 {
			sep = []byte("\n")
		}
		text := bytes.Join(pieces, sep)
		*s = scan(text)
		if i == 0 {
			*s = merge(*s, merge(seams(pieces), seams(names)))
		}
		r, e := model.Scan(text, remaining)
		if e != nil {
			return nil, e
		}
		remaining -= r.Cost
		s.Neural = r.Alert
		s.Cost = r.Cost
		s.Windows = r.Windows
		s.Partial = r.Partial
	}
	return c, nil
}

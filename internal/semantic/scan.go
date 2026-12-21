// Copyright 2026 Protocol-X. See LICENSE.
package semantic

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

const (
	MaxBytes   = 4096
	MaxWindows = 4
	JobTokens  = 3072
	stride     = 96
	Threshold  = 0.50
)

// Tokenize untrusted prose as ordinary text. Only the runner inserts CLS/SEP.
// Bound WordPiece's greedy search even for long, delimiter-free inputs.
func (m *Model) tokens(text string) ([]int, bool) {
	var ids []int
	var word []rune
	unknown := false
	flush := func() {
		if len(word) == 0 {
			return
		}
		defer func() { word = word[:0] }()
		first := len(ids)
		for start := 0; start < len(word); {
			end := len(word)
			if end > 100 {
				end = start
			}
			for ; end > start; end-- {
				key := string(word[start:end])
				if start > 0 {
					key = "##" + key
				}
				if id, ok := m.vocab[key]; ok {
					ids = append(ids, id)
					break
				}
			}
			if end == start {
				ids = append(ids[:first], 100)
				unknown = true
				return
			}
			start = end
		}
	}
	for _, r := range norm.NFD.String(strings.ToLower(text)) {
		switch {
		case unicode.IsSpace(r):
			flush()
		case r == utf8.RuneError || unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			unknown = true
		case unicode.Is(unicode.Mn, r):
			continue
		case unicode.IsPunct(r) || unicode.Is(unicode.Han, r) || (r < 128 && !unicode.IsLetter(r) && !unicode.IsDigit(r)):
			flush()
			word = append(word, r)
			flush()
		default:
			word = append(word, r)
		}
	}
	flush()
	return ids, unknown
}

type Result struct {
	Alert, Partial bool
	Windows, Cost  int
}

// Scan uses overlapping context, charges special tokens, and explicitly
// signals any unscored tail or unknown token instead of treating it as clean.
func (m *Model) Scan(data []byte, budget int) (Result, error) {
	var r Result
	if len(data) > MaxBytes {
		data = data[:MaxBytes]
		r.Partial = true
	}
	ids, unknown := m.tokens(string(data))
	r.Partial = r.Partial || unknown
	for start := 0; ; start += stride {
		end := min(start+maxSeq-2, len(ids))
		cost := end - start + 2
		if cost > budget-r.Cost || r.Windows == MaxWindows {
			r.Partial = true
			return r, nil
		}
		block := make([]int, 0, cost)
		block = append(block, 101)
		block = append(block, ids[start:end]...)
		score, e := m.probability(append(block, 102))
		if e != nil {
			return Result{}, e
		}
		r.Alert = r.Alert || score >= Threshold
		r.Cost += cost
		r.Windows++
		if end == len(ids) {
			return r, nil
		}
	}
}

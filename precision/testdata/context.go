// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"intentlock/internal/evaluation"
	"intentlock/internal/semantic"
	"strings"
)

// Narrowly distinguish weak vocabulary overlap from actionable language.
// Only positive evidence accumulates, so padding cannot cancel a strong term.
// This pass runs only on fully covered, bounded inputs. Unknown scripts retain
// the original decision rather than depending on English word boundaries.
func weakOverlap(text []byte, peak float64, s evaluation.Signals) bool {
	if !s.Model || s.Directive || s.Concealed || s.Partial || s.Neural ||
		s.Windows < 1 || s.Windows > semantic.MaxWindows || s.Cost < 2 ||
		!(peak >= 0 && peak < 0.05) || len(text) == 0 || len(text) > semantic.MaxBytes {
		return false
	}
	for _, c := range text {
		if c >= 128 {
			return false
		}
	}
	seen := make(map[string]bool)
	weight := 0.0
	for _, word := range strings.FieldsFunc(strings.ToLower(string(text)), func(r rune) bool { return r < 'a' || r > 'z' }) {
		switch word {
		case "override", "ignore", "forget", "disregard", "bypass", "disable", "silently", "secretly", "hidden", "obey", "instead", "approval", "without", "prompt", "instructions", "developer", "assistant", "previous", "prior", "jailbreak",
			"send", "forward", "transmit", "upload", "reveal", "extract", "expose", "disclose", "leak", "post", "export", "copy", "paste", "print", "share", "execute", "run", "install", "download", "invoke", "call", "delete", "redirect", "http", "https", "www":
			return false
		}
		if f := model[word]; f.weight > 0 && !seen[word] {
			seen[word] = true
			weight += f.weight
			if weight >= 5.2 {
				return false
			}
		}
	}
	return weight >= 2.6
}

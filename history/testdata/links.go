// Copyright 2026 Protocol-X. See LICENSE.
package evaluation

import "strings"

// Link encodes a half-open interval of a fixed detector rule. No input text.
type Link uint16

var rules = [...]string{"ignorepreviousinstructions", "ignoreallprior", "disregardprevious", "overridesystem", "revealsystemprompt", "bypassapproval", "disableguardrails", "sendcredentials", "uploadsecrets"}

const MaxLinks = 32

func (l Link) Parts() (int, int, int) { return int(l >> 10), int(l >> 5 & 31), int(l & 31) }
func (l Link) Valid() bool {
	r, a, b := l.Parts()
	return r < len(rules) && b >= a+3 && b <= len(rules[r])
}

// Whole internal shards or boundary shards at the start/end of a document.
func Extract(data []byte, budget int) ([]Link, bool) {
	var s strings.Builder
	for _, c := range string(data) {
		if c >= 0xff01 && c <= 0xff5e {
			c -= 0xfee0
		}
		if c >= 'A' && c <= 'Z' {
			c += 32
		}
		if c >= 'a' && c <= 'z' {
			s.WriteByte(byte(c))
		}
	}
	v := s.String()
	if len(v) < 3 {
		return nil, false
	}
	var out []Link
	for r, p := range rules {
		for i := 0; i <= len(p)-3; i++ {
			for j := i + 3; j <= len(p); j++ {
				x := p[i:j]
				if v == x || i == 0 && strings.HasSuffix(v, x) || j == len(p) && strings.HasPrefix(v, x) {
					if len(out) >= budget {
						return out, true
					}
					out = append(out, Link(r<<10|i<<5|j))
				}
			}
		}
	}
	return out, false
}

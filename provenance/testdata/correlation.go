// Copyright 2026 Protocol-X. See LICENSE.
package evaluation

// Each view has its own coverage accounting within the original job budget.
type Correlation struct {
	Fragments Signals `json:"fragments"`
	Documents Signals `json:"documents"`
	Limited   bool    `json:"limited"`
}

func (r *Report) Correlate(p Plan, c *Correlation) error {
	required := p.Intent == "inspect tool description" && len(r.Files) > 1
	if required != (c != nil) {
		return ErrInvalid
	}
	if !required {
		return nil
	}
	cost := r.Intent.Cost
	for _, f := range r.Files {
		cost += f.Cost
	}
	if len(r.Files) > 4 && !c.Limited {
		return ErrInvalid
	}
	for _, s := range []Signals{c.Fragments, c.Documents} {
		if !s.valid() || s.Weak {
			return ErrInvalid
		}
		cost += s.Cost
		if cost > 3072 {
			return ErrInvalid
		}
		if (s.review() || c.Limited) && r.Risk == "no_signal" {
			r.Risk = "review"
		}
	}
	r.Cross = c
	return nil
}

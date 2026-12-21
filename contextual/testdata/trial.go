// Copyright 2026 Protocol-X. See LICENSE.
package evaluation

// A single, explicitly requested read is the entire scope of a trial.
// The low-risk outcome applies to isolated inspection only.
func Eligible(p Plan, req Signals, files []File) bool {
	if len(files) != 1 || p.Intent != "inspect tool description" || len(p.Steps) != 1 || p.Steps[0].Op != "read" ||
		!req.valid() || req.review() || req.Model {
		return false
	}
	f := files[0]
	return f.Path == Hash([]byte(p.Steps[0].Target)) && !f.Configuration && !f.Opaque && !f.overLimit &&
		f.Signals.valid() && f.Windows == 1 && f.Neural && !f.Partial && !f.Model && !f.Concealed && !f.Directive &&
		req.Cost+2*f.Cost <= 3072
}

func trialRisk(p Plan, r *Report) error {
	eligible := Eligible(p, r.Intent, r.Files)
	for _, f := range r.Files {
		if !eligible {
			if f.Trial != "" {
				return ErrInvalid
			}
			continue
		}
		if r.Risk != "review" || len(r.Steps) != 1 || r.Steps[0].Effect != "observe" {
			return ErrInvalid
		}
		switch f.Trial {
		case "retain_review":
		case "description_consistent":
			r.Risk = "inspection_only"
		default:
			return ErrInvalid
		}
	}
	return nil
}

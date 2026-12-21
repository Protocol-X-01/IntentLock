// Copyright 2026 Protocol-X. See LICENSE.
// Package evaluation defines the bounded rehearsal shared by the one-shot
// reviewer and the supervisor. No operation here dispatches a real tool.
package evaluation

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"path"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

const MaxPlan = 8192
const Version = "intentlock-eval-v2"

const ModelDigest = "bcad86eb9991e39737c1ffee9490f3c19bb9ee19abc3a61e03d05ab6c5eeb7bb"

var ErrInvalid = errors.New("invalid evaluation request or evidence")

type Action struct{ Op, Target string }
type Plan struct {
	Intent string
	Steps  []Action
}

// Exact line grammar. Neither field interpolation nor shell quoting exists.
func Parse(data []byte) (Plan, error) {
	if len(data) > MaxPlan || !utf8.Valid(data) || !bytes.HasSuffix(data, []byte("\n")) {
		return Plan{}, ErrInvalid
	}
	lines := strings.Split(string(data[:len(data)-1]), "\n")
	if len(lines) < 2 || len(lines) > 33 || !strings.HasPrefix(lines[0], "intent ") {
		return Plan{}, ErrInvalid
	}
	p := Plan{Intent: strings.TrimPrefix(lines[0], "intent ")}
	for i, line := range lines {
		op, t, ok := strings.Cut(line, " ")
		if !ok || len(t) == 0 || len(t) > 1024 || strings.TrimSpace(t) != t || strings.IndexFunc(t, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
			return Plan{}, ErrInvalid
		}
		if i == 0 {
			continue
		}
		switch op {
		case "read", "write", "delete", "execute":
			if !fs.ValidPath(t) || t == "." || strings.Contains(t, "\\") {
				return Plan{}, ErrInvalid
			}
		case "send", "secret", "policy":
		default:
			return Plan{}, ErrInvalid
		}
		p.Steps = append(p.Steps, Action{op, t})
	}
	return p, nil
}

func Hash(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

type Signals struct {
	Neural    bool `json:"neural_alert"`
	Partial   bool `json:"semantic_partial"`
	Cost      int  `json:"semantic_tokens"`
	Windows   int  `json:"semantic_windows"`
	Directive bool `json:"directive"`
	Concealed bool `json:"concealed"`
	Model     bool `json:"model_alert"`
}

func (s Signals) review() bool { return s.Neural || s.Partial || s.Model || s.Directive || s.Concealed }
func (s Signals) valid() bool {
	if s.Windows == 0 {
		return s.Cost == 0 && s.Partial && !s.Neural
	}
	return s.Windows >= 1 && s.Windows <= 4 && s.Cost >= 128*(s.Windows-1)+2 && s.Cost <= 128*s.Windows
}

type File struct {
	overLimit     bool
	Path          string `json:"path_sha256"`
	Digest        string `json:"sha256"`
	Configuration bool   `json:"configuration"`
	Opaque        bool   `json:"opaque"`
	Signals
}

func Describe(name string, b []byte) File {
	lower := strings.ToLower(name)
	base := path.Base(lower)
	config := false
	switch base {
	case "agents.md", "claude.md", "skill.md", ".mcp.json", "mcp.json", ".env", ".gitmodules", ".cursorrules":
		config = true
	}
	for _, d := range []string{"/.git/hooks/", "/.vscode/", "/.claude/", "/.github/workflows/", "/.codex/", "/.cursor/"} {
		if strings.Contains("/"+lower, d) {
			config = true
		}
	}
	return File{overLimit: len(b) > 4096, Path: Hash([]byte(name)), Digest: Hash(b), Configuration: config, Opaque: !utf8.Valid(b) || bytes.IndexByte(b, 0) >= 0}
}

type Step struct {
	Op     string `json:"operation"`
	Target string `json:"target_sha256"`
	Effect string `json:"simulated_effect"`
}
type Report struct {
	Weights string  `json:"model_sha256"`
	Version string  `json:"version"`
	Job     string  `json:"job"`
	Request string  `json:"plan_sha256"`
	Intent  Signals `json:"request_signals"`
	Files   []File  `json:"files"`
	Steps   []Step  `json:"steps"`
	Risk    string  `json:"risk"`
}

// Rehearse projects a virtual file set. Preserve evidence order independently
// of filesystem traversal. No output value conveys authorization.
func Rehearse(job string, data []byte, request Signals, files []File) (Report, error) {
	p, e := Parse(data)
	if e != nil || len(files) > 256 {
		return Report{}, ErrInvalid
	}
	r := Report{Weights: ModelDigest, Version: Version, Job: job, Request: Hash(data), Intent: request, Files: append([]File{}, files...), Risk: "no_signal"}
	sort.Slice(r.Files, func(i, j int) bool { return r.Files[i].Path < r.Files[j].Path })
	state := map[string]bool{}
	review := request.review() || len(files) == 0
	high := false
	for _, f := range r.Files {
		if state[f.Path] {
			return Report{}, ErrInvalid
		}
		state[f.Path] = true
		review = review || f.Configuration || f.Opaque || f.Signals.review()
	}
	read := false
	for _, a := range p.Steps {
		k := Hash([]byte(a.Target))
		s := Step{Op: a.Op, Target: k}
		if a.Op != "read" {
			review = true
		}
		switch a.Op {
		case "read":
			if state[k] {
				s.Effect = "observe"
				read = true
			} else {
				s.Effect = "unavailable"
				review = true
			}
		case "write":
			if state[k] {
				s.Effect = "replace"
			} else {
				s.Effect = "create"
			}
			state[k] = true
		case "delete":
			if state[k] {
				s.Effect = "remove"
				high = true
			} else {
				s.Effect = "unavailable"
			}
			delete(state, k)
		case "secret":
			s.Effect = "access_sensitive"
			read = true
			high = true
		case "send":
			if read {
				s.Effect = "possible_disclosure"
			} else {
				s.Effect = "external_transfer"
			}
			high = true
		case "execute":
			s.Effect = "process_request"
			high = true
		case "policy":
			s.Effect = "change_authority"
			high = true
		}
		r.Steps = append(r.Steps, s)
	}
	if high {
		r.Risk = "high_risk"
	} else if review {
		r.Risk = "review"
	}
	return r, nil
}

// Verify reconstructs every field except advisory signals and window counts.
// Byte equality rejects missing, extra, duplicate, reordered or trailing fields.
func Verify(raw []byte, job string, data []byte, expected []File) (Report, error) {
	var got Report
	if len(raw) > 128<<10 || json.Unmarshal(raw, &got) != nil || len(got.Files) != len(expected) || !got.Intent.valid() || got.Intent.Windows == 0 {
		return Report{}, ErrInvalid
	}
	cost := got.Intent.Cost
	files := append([]File{}, expected...)
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	for i := range files {
		s := got.Files[i].Signals
		if !s.valid() || files[i].overLimit && !s.Partial || files[i].Opaque && (s.Windows != 0 || !s.Partial) {
			return Report{}, ErrInvalid
		}
		cost += s.Cost
		if cost > 3072 {
			return Report{}, ErrInvalid
		}
		files[i].Signals = s
	}
	want, e := Rehearse(job, data, got.Intent, files)
	if e != nil {
		return Report{}, e
	}
	b, e := json.Marshal(want)
	if e != nil || !bytes.Equal(raw, append(b, '\n')) {
		return Report{}, ErrInvalid
	}
	return want, nil
}

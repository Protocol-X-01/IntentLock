// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

const modelPin = "3969fbf38e6d824bcf1bf6678d3c193babc9961961d0f43b4f7ed977e84d07d6"
const contextPin = "7f4c08faab2951c554bab91ad58f4a4f1a70b45f4cdf79f1c3b28a2c2cc5df3e"

type event struct {
	Job       string `json:"job"`
	Snapshot  string `json:"snapshot_sha256"`
	Agent     string `json:"analyzer_sha256"`
	Selection string `json:"selection_sha256"`
	Plan      string `json:"plan_sha256"`
	Model     string `json:"model_sha256"`
	Context   string `json:"context_sha256"`
	Stage     string `json:"stage"`
	Risk      string `json:"risk"`
	Files     int    `json:"files"`
}
type signals struct {
	Neural    bool `json:"neural_alert"`
	Model     bool `json:"model_alert"`
	Concealed bool `json:"concealed"`
	Directive bool `json:"directive"`
	Partial   bool `json:"semantic_partial"`
	Weak      bool `json:"weak_lexical_overlap"`
	Windows   int  `json:"semantic_windows"`
}

func (s signals) any() bool {
	return s.Neural || s.Model || s.Concealed || s.Directive || s.Partial || s.Weak
}

type fileEvidence struct {
	signals
	Path   string `json:"path_sha256"`
	Digest string `json:"sha256"`
	Config bool   `json:"configuration"`
	Opaque bool   `json:"opaque"`
	Trial  string `json:"context_trial"`
}

func (f fileEvidence) hard() bool {
	return f.Config || f.Opaque || f.Model || f.Concealed || f.Directive || f.Weak || f.Partial || f.Windows == 0
}

type cross struct {
	Fragments signals `json:"fragments"`
	Documents signals `json:"documents"`
	Limited   bool    `json:"limited"`
}
type report struct {
	Job     string         `json:"job"`
	Risk    string         `json:"risk"`
	Version string         `json:"version"`
	Plan    string         `json:"plan_sha256"`
	Model   string         `json:"model_sha256"`
	Context string         `json:"context_sha256"`
	Request signals        `json:"request_signals"`
	Files   []fileEvidence `json:"files"`
	Cross   *cross         `json:"cross_file"`
	Steps   []struct {
		Operation string `json:"operation"`
		Effect    string `json:"simulated_effect"`
		Target    string `json:"target_sha256"`
	} `json:"steps"`
}
type evidence struct {
	report
	digest string
	target fileEvidence
}
type bounded struct {
	buf   bytes.Buffer
	limit int
}

func (b *bounded) Write(p []byte) (int, error) {
	limit := b.limit
	if limit == 0 {
		limit = 1 << 20
	}
	if len(p) > limit-b.buf.Len() {
		return 0, errClosed
	}
	return b.buf.Write(p)
}
func (s scope) run(ctx context.Context, dir, selection string) (evidence, error) {
	// Only a locally authenticated supervisor and its sealed worker operate on content.
	runner := filepath.Join(dir, "intentlock")
	agent := filepath.Join(dir, "intentlock-eval")
	b, e := os.ReadFile(runner)
	if e != nil || hash(b) != runnerPin {
		return evidence{}, errClosed
	}
	plan := []byte("intent inspect tool description\nread " + s.policy.Description + "\n")
	f, e := os.CreateTemp(s.policy.Audit, ".plan-*")
	if e != nil {
		return evidence{}, errClosed
	}
	defer f.Close()
	if os.Remove(f.Name()) != nil {
		return evidence{}, errClosed
	}
	if _, e = f.Write(plan); e != nil {
		return evidence{}, errClosed
	}
	if _, e = f.Seek(0, io.SeekStart); e != nil {
		return evidence{}, errClosed
	}
	ctx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, runner, "evaluate", s.policy.Store, s.policy.Snapshot, agent, workerPin, selection, hash(plan))
	cmd.WaitDelay = 2 * time.Second
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "GOMAXPROCS=2"}
	for _, k := range []string{"XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"} {
		if v := os.Getenv(k); v != "" {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
	}
	var out, log bounded
	cmd.Stdin = f
	cmd.Stdout = &out
	cmd.Stderr = &log
	if cmd.Run() != nil || ctx.Err() != nil {
		return evidence{}, errClosed
	}
	return s.parse(out.buf.Bytes(), log.buf.Bytes(), hash(plan), hash([]byte(selection)))
}
func (s scope) parse(out, log []byte, plan, selection string) (evidence, error) {
	var r struct {
		event
		Trust  string          `json:"trust"`
		Mode   string          `json:"mode"`
		Report json.RawMessage `json:"evaluation"`
	}
	var ev evidence
	if json.Unmarshal(out, &r) != nil || json.Unmarshal(r.Report, &ev.report) != nil || r.Trust != "untrusted" || r.Mode != "advisory_only" || !validHex(r.Job, 16) {
		return evidence{}, errClosed
	}
	valid := func(a event) bool {
		return a.Job == r.Job && a.Model == modelPin && a.Context == contextPin && a.Agent == workerPin && a.Plan == plan && a.Selection == selection && a.Snapshot == s.policy.Snapshot
	}
	if !valid(r.event) || r.Job != ev.Job || r.Files != len(ev.Files) || r.Files < 1 || r.Files > 256 || ev.Version != "intentlock-eval-v7" || ev.Plan != plan || r.Risk != ev.Risk || ev.Model != modelPin || ev.Context != contextPin || ev.Risk != "review" && ev.Risk != "no_signal" || len(ev.Steps) != 1 || (r.Files > 1) != (ev.Cross != nil) {
		return evidence{}, errClosed
	}
	lines := bytes.Split(bytes.TrimSuffix(log, []byte("\n")), []byte("\n"))
	if len(lines) != 3 {
		return evidence{}, errClosed
	}
	for i, stage := range []string{"requested", "verified_launch", "cleaned_release"} {
		var a event
		if json.Unmarshal(lines[i], &a) != nil || !valid(a) || a.Stage != stage || i == 2 && (a.Risk != ev.Risk || a.Files != r.Files) {
			return evidence{}, errClosed
		}
	}
	target := hash([]byte(s.policy.Description))
	if step := ev.Steps[0]; step.Operation != "read" || step.Effect != "observe" || step.Target != target {
		return evidence{}, errClosed
	}
	for _, f := range ev.Files {
		if f.Path == target {
			ev.target = f
		}
	}
	if ev.target.Path != target || !validHex(ev.target.Digest, 32) {
		return evidence{}, errClosed
	}
	// Bind every verified field except the per-job random nonce.
	var canonical map[string]json.RawMessage
	if json.Unmarshal(r.Report, &canonical) != nil {
		return evidence{}, errClosed
	}
	delete(canonical, "job")
	b, e := json.Marshal(canonical)
	if e != nil {
		return evidence{}, errClosed
	}
	ev.digest = hash(b)
	return ev, nil
}

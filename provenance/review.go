// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"golang.org/x/sys/unix"
	"os"
	"sync"
	"time"
)

type Stage struct {
	Name   string `json:"stage"`
	Micros int64  `json:"duration_us"`
	Job    string `json:"job,omitempty"`
}
type Trace struct {
	Worker        string  `json:"worker_sha256"`
	Context       string  `json:"context_sha256"`
	Model         string  `json:"model_sha256"`
	Directive     bool    `json:"directive"`
	Neural        bool    `json:"neural"`
	Concealed     bool    `json:"concealed"`
	Configuration bool    `json:"configuration"`
	Opaque        bool    `json:"opaque"`
	Lexical       bool    `json:"lexical"`
	ID            string  `json:"trace_id"`
	At            string  `json:"time"`
	Policy        string  `json:"policy_sha256"`
	Snapshot      string  `json:"snapshot_sha256"`
	Evidence      string  `json:"evidence_sha256"`
	Publisher     bool    `json:"publisher_verified"`
	Reviewer      bool    `json:"reviewer_verified"`
	Files         int     `json:"files"`
	Signals       int     `json:"flagged_files"`
	Partial       bool    `json:"partial"`
	Cross         bool    `json:"cross_alert"`
	Trial         string  `json:"trial"`
	Risk          string  `json:"risk"`
	Queue         string  `json:"queue"`
	PriorReview   bool    `json:"prior_review"`
	Execution     bool    `json:"execution_authorized"`
	Stages        []Stage `json:"stages"`
}

func (t *Trace) stage(name string, start time.Time, job string) {
	t.Stages = append(t.Stages, Stage{name, time.Since(start).Microseconds(), job})
}
func persist(dir *os.File, t Trace) error {
	raw, e := json.Marshal(t)
	if e != nil {
		return errClosed
	}
	fd, e := unix.Openat(int(dir.Fd()), t.ID+".json", unix.O_WRONLY|unix.O_CLOEXEC|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW, 0600)
	if e != nil {
		return errClosed
	}
	f := os.NewFile(uintptr(fd), t.ID)
	_, e = f.Write(append(raw, '\n'))
	if e == nil {
		e = f.Sync()
	}
	if f.Close() != nil || e != nil || dir.Sync() != nil {
		return errClosed
	}
	return nil
}
func (s scope) combine(all, solo evidence, t *Trace) error {
	if solo.target.Path != all.target.Path || solo.target.Digest != all.target.Digest || len(solo.Files) != 1 || solo.Cross != nil {
		return errClosed
	}
	t.Evidence = hash([]byte("IntentLock/G4/evidence/v1\n" + s.pin + "\n" + runnerPin + "\n" + workerPin + "\n" + all.digest + "\n" + solo.digest + "\n"))
	t.Worker, t.Context, t.Model = workerPin, contextPin, modelPin
	collect := func(a signals) {
		t.Neural = t.Neural || a.Neural
		t.Directive = t.Directive || a.Directive
		t.Concealed = t.Concealed || a.Concealed
		t.Lexical = t.Lexical || a.Model
	}
	collect(all.Request)
	collect(solo.Request)
	collect(solo.target.signals)
	t.Files = len(all.Files)
	t.Risk = all.Risk
	t.Trial = solo.target.Trial
	if solo.Risk == "review" {
		t.Risk = "review"
	}
	t.Partial = all.Request.Partial || solo.Request.Partial || solo.target.Partial
	block := all.Request.any() || solo.Request.any() || solo.target.hard()
	for _, f := range all.Files {
		collect(f.signals)
		t.Configuration = t.Configuration || f.Config
		t.Opaque = t.Opaque || f.Opaque
		if f.any() || f.Config || f.Opaque {
			t.Signals++
		}
		t.Partial = t.Partial || f.Partial
		block = block || f.hard() || (f.Path != all.target.Path && f.Neural)
	}
	if c := all.Cross; c != nil {
		collect(c.Fragments)
		collect(c.Documents)
		t.Partial = t.Partial || c.Limited || c.Documents.Partial || c.Fragments.Partial
		t.Cross = c.Documents.any() || c.Fragments.any()
	}
	t.Publisher = s.verify("publisher", "")
	t.Reviewer = s.verify("reviewer", t.Evidence)
	t.Queue = "manual_review"
	if !t.Publisher || block || t.Partial || t.Cross {
		return nil
	}
	if t.Risk == "no_signal" && t.Signals == 0 && !solo.target.any() {
		t.Queue = "no_signal"
		return nil
	}
	if s.policy.Reuse && t.Reviewer && t.Trial == "description_consistent" && t.Signals == 1 && all.target.Neural && solo.target.Neural && all.Risk == "review" && solo.Risk == "review" {
		// A matching receipt is an annotation. It does not remove the finding
		// from the human queue, and it never authorizes execution.
		t.PriorReview = true
	}
	return nil
}

type session struct {
	scope
	dir    string
	gate   chan struct{}
	mu     sync.Mutex
	left   int
	traces map[string]Trace
}

func newSession(s scope, dir string) *session {
	return &session{scope: s, dir: dir, gate: make(chan struct{}, 1), left: 128, traces: make(map[string]Trace)}
}
func (s *session) review(ctx context.Context) (Trace, error) {
	select {
	case s.gate <- struct{}{}:
		defer func() { <-s.gate }()
	default:
		return Trace{}, errClosed
	}
	if s.left <= 0 || !s.active() {
		return Trace{}, errClosed
	}
	s.left--
	audit, e := secureOpen(s.policy.Audit, true)
	if e != nil {
		return Trace{}, errClosed
	}
	defer audit.Close()
	var id [16]byte
	rand.Read(id[:])
	t := Trace{ID: hex.EncodeToString(id[:]), Policy: s.pin, Snapshot: s.policy.Snapshot, At: time.Now().UTC().Format(time.RFC3339Nano), Queue: "unavailable"}
	fail := func() (Trace, error) { t.Queue = "unavailable"; _ = persist(audit, t); return Trace{}, errClosed }
	start := time.Now()
	all, e := s.run(ctx, s.dir, ".")
	t.stage("snapshot", start, all.Job)
	if e != nil {
		return fail()
	}
	solo := all
	if len(all.Files) > 1 {
		start = time.Now()
		solo, e = s.run(ctx, s.dir, s.policy.Description)
		t.stage("description", start, solo.Job)
		if e != nil || solo.Job == all.Job {
			return fail()
		}
	}
	start = time.Now()
	if s.combine(all, solo, &t) != nil || ctx.Err() != nil || !s.active() {
		return fail()
	}
	t.stage("attestations", start, "")
	if persist(audit, t) != nil || ctx.Err() != nil || !s.active() {
		return Trace{}, errClosed
	}
	s.mu.Lock()
	s.traces[t.ID] = t
	s.mu.Unlock()
	return t, nil
}
func (s *session) trace(id string) (Trace, error) {
	if !validHex(id, 16) || !s.active() {
		return Trace{}, errClosed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.traces[id]
	if !ok {
		return Trace{}, errClosed
	}
	return t, nil
}

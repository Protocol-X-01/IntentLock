// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

var runnerPin, workerPin string

type proof struct {
	Job       string `json:"job"`
	Snapshot  string `json:"snapshot_sha256"`
	Worker    string `json:"analyzer_sha256"`
	Selection string `json:"selection_sha256"`
}

func trial(ctx context.Context, dir, base string, raw []byte, want Effect) (string, error) {
	runner, worker := filepath.Join(dir, "intentlock"), filepath.Join(dir, "intentlock-trial")
	b, e := os.ReadFile(runner)
	if e != nil || hash(b) != runnerPin {
		return "", errClosed
	}
	d, e := os.MkdirTemp(base, ".trial-")
	if e != nil {
		return "", errClosed
	}
	defer os.RemoveAll(d)
	src, store := filepath.Join(d, "input"), filepath.Join(d, "store")
	if os.Mkdir(src, 0700) != nil || os.Mkdir(store, 0700) != nil || os.WriteFile(filepath.Join(src, "plan"), raw, 0600) != nil {
		return "", errClosed
	}
	run := func(args ...string) ([]byte, []byte, error) {
		cmd := exec.CommandContext(ctx, runner, args...)
		cmd.WaitDelay = 2 * time.Second
		cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "GOMAXPROCS=2"}
		for _, k := range []string{"XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"} {
			if v := os.Getenv(k); v != "" {
				cmd.Env = append(cmd.Env, k+"="+v)
			}
		}
		var out, log bounded
		cmd.Stdout = &out
		cmd.Stderr = &log
		e := cmd.Run()
		return out.buf.Bytes(), log.buf.Bytes(), e
	}
	var snap struct {
		SHA string `json:"sha256"`
	}
	out, _, e := run("snapshot", src, store)
	if e != nil || json.Unmarshal(out, &snap) != nil || !validHex(snap.SHA, 32) {
		return "", errClosed
	}
	out, log, e := run("sandbox", store, snap.SHA, worker, workerPin, ".")
	var r struct {
		proof
		Trust, Text  string
		Files, Bytes int
	}
	if e != nil || json.Unmarshal(out, &r) != nil || r.Trust != "untrusted" || r.Files != 1 || r.Bytes != len(raw) || r.Snapshot != snap.SHA || r.Selection != hash([]byte(".")) || r.Worker != workerPin || !validHex(r.Job, 16) {
		return "", errClosed
	}
	lines := bytes.Split(bytes.TrimSuffix(log, []byte{'\n'}), []byte{'\n'})
	if len(lines) != 3 {
		return "", errClosed
	}
	for i, name := range []string{"requested", "verified_launch", "cleaned_release"} {
		var a struct {
			proof
			Stage string
		}
		if json.Unmarshal(lines[i], &a) != nil || a.proof != r.proof || a.Stage != name {
			return "", errClosed
		}
	}
	expected, _ := json.Marshal(want)
	if r.Text != string(expected)+"\n" || ctx.Err() != nil {
		return "", errClosed
	}
	if os.RemoveAll(d) != nil {
		return "", errClosed
	}
	return r.Job, nil
}

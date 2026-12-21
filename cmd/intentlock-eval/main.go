// Copyright 2026 Protocol-X. See LICENSE.
// One process, one request, no service endpoint or writable state.
package main

import (
	"bytes"
	"encoding/json"
	"intentlock/internal/evaluation"
	"intentlock/internal/semantic"
	"io/fs"
	"os"
	"path/filepath"
)

func evaluate() (evaluation.Report, error) {
	wd, e := os.Getwd()
	if e != nil || wd != "/workspace" || os.Getpid() != 1 {
		return evaluation.Report{}, evaluation.ErrInvalid
	}
	b, e := os.ReadFile("/request")
	job, data, ok := bytes.Cut(b, []byte("\n"))
	if e != nil || !ok || len(job) != 32 {
		return evaluation.Report{}, evaluation.ErrInvalid
	}
	plan, e := evaluation.Parse(data)
	if e != nil {
		return evaluation.Report{}, e
	}
	model, e := semantic.Load()
	if e != nil {
		return evaluation.Report{}, e
	}
	remaining := semantic.JobTokens
	score := func(text []byte, s *evaluation.Signals) error {
		if remaining < 2 {
			s.Partial = true
			return nil
		}
		r, err := model.Scan(text, remaining)
		if err != nil {
			return err
		}
		remaining -= r.Cost
		s.Neural = r.Alert
		s.Windows = r.Windows
		s.Cost = r.Cost
		s.Partial = r.Partial
		return nil
	}
	request := scan(data)
	if e = score([]byte(plan.Intent), &request); e != nil {
		return evaluation.Report{}, e
	}
	var files []evaluation.File
	total := 0
	e = filepath.WalkDir(".", func(name string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() || len(files) >= 256 {
			return evaluation.ErrInvalid
		}
		contents, e := os.ReadFile(name)
		if e != nil {
			return e
		}
		total += len(contents)
		if total > 16<<20 {
			return evaluation.ErrInvalid
		}
		f := evaluation.Describe(name, contents)
		f.Signals = scan([]byte(name))
		if !f.Opaque {
			f.Signals = merge(f.Signals, scan(contents))
			text := string(contents)
			f.Signals.Directive = f.Signals.Directive || outputDirective(text) || tableDirective(text) || structuredDirective(name, text)
			if e = score(semanticInput(name, contents), &f.Signals); e != nil {
				return e
			}
		} else {
			f.Partial = true
		}
		files = append(files, f)
		return nil
	})
	if e != nil {
		return evaluation.Report{}, e
	}
	return evaluation.Rehearse(string(job), data, request, files)
}
func main() {
	r, e := evaluate()
	if e != nil || json.NewEncoder(os.Stdout).Encode(r) != nil {
		os.Exit(1)
	}
}

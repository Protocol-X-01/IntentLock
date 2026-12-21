// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestVerifyIntakeBindsExactContentAndAudit(t *testing.T) {
	id, worker := hash([]byte("version")), hash([]byte("worker"))
	path, plan, content := "example.xml", hash([]byte("plan")), hash([]byte("approved text"))
	for _, tc := range []struct {
		name     string
		update   func(map[string]any, map[string]any, map[string]any, []map[string]any)
		expected error
	}{
		{"approved", nil, nil},
		{"directive", func(_ map[string]any, _ map[string]any, f map[string]any, _ []map[string]any) {
			f["directive"] = true
		}, errIntakeDenied},
		{"wrong version", func(o map[string]any, _ map[string]any, _ map[string]any, _ []map[string]any) {
			o["snapshot_sha256"] = hash([]byte("other version"))
		}, errIntakeUnavailable},
		{"wrong bytes", func(_ map[string]any, _ map[string]any, f map[string]any, _ []map[string]any) {
			f["sha256"] = hash([]byte("substitute text"))
		}, errIntakeUnavailable},
		{"wrong plan", func(_ map[string]any, i map[string]any, _ map[string]any, _ []map[string]any) {
			i["plan_sha256"] = hash([]byte("other plan"))
		}, errIntakeUnavailable},
		{"missing cleanup", func(_ map[string]any, _ map[string]any, _ map[string]any, events []map[string]any) {
			events[2]["stage"] = "denied"
		}, errIntakeUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			job := strings.Repeat("1", 32)
			event := func(stage string) map[string]any {
				return map[string]any{"snapshot_sha256": id, "analyzer_sha256": worker, "selection_sha256": hash([]byte(path)),
					"plan_sha256": plan, "model_sha256": intakeModel, "job": job, "stage": stage, "files": 1, "risk": "review"}
			}
			file := map[string]any{"path_sha256": hash([]byte(path)), "sha256": content}
			inner := map[string]any{"version": "intentlock-eval-v2", "job": job, "model_sha256": intakeModel,
				"plan_sha256": plan, "risk": "review", "files": []map[string]any{file}}
			outer := event("cleaned_release")
			outer["trust"], outer["mode"], outer["evaluation"] = "untrusted", "advisory_only", inner
			events := []map[string]any{event("requested"), event("verified_launch"), event("cleaned_release")}
			if tc.update != nil {
				tc.update(outer, inner, file, events)
			}
			wire, _ := json.Marshal(outer)
			var audit strings.Builder
			for _, e := range events {
				if err := json.NewEncoder(&audit).Encode(e); err != nil {
					t.Fatal(err)
				}
			}
			risk, err := verifyIntake(string(wire), audit.String(), id, worker, path, plan, content)
			if !errors.Is(err, tc.expected) || (err == nil && risk != "review") {
				t.Fatalf("risk %q, error %v; wanted %v", risk, err, tc.expected)
			}
		})
	}
}

// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

type monitorEvent struct {
	Time     time.Time `json:"time"`
	Plan     string    `json:"base_plan_sha256"`
	Provider string    `json:"provider"`
	Event    string    `json:"event"`
	State    string    `json:"state"`
	Proposal string    `json:"proposal,omitempty"`
}

type replicaHealth struct {
	replica replica
	state   string
}

func runMonitor(ctx context.Context, client *http.Client, args []string, out io.Writer) error {
	if len(args) != 9 && len(args) != 10 {
		return errors.New("usage: intentlock-handoff monitor SHA256 RETAIN_THROUGH_UTC PLAN PUBLISHER_PUB VERIFIER_PUB PUBLISHER_SIG VERIFIER_SIG BASE_PLAN_SHA256 STATE_DIR [INTERVAL]")
	}
	interval := time.Minute
	if len(args) == 10 {
		var err error
		interval, err = time.ParseDuration(args[9])
		if err != nil || interval < 15*time.Second || interval > time.Hour {
			return errors.New("monitor interval must be between 15s and 1h")
		}
	}
	plan, err := loadPinnedPlan(args)
	if err != nil {
		return err
	}
	dir, err := openMonitorState(args[8])
	if err != nil {
		return err
	}
	defer dir.Close()
	return monitorPlan(ctx, client, plan, dir, interval, out)
}

func monitorPlan(parent context.Context, client *http.Client, plan approvedPlan, dir *os.File, interval time.Duration, out io.Writer) error {
	ctx, cancel := context.WithDeadline(parent, plan.expiresAt)
	defer cancel()
	events := json.NewEncoder(out)
	misses := make(map[string]int, len(plan.replicas))
	for ctx.Err() == nil {
		if err := monitorRound(ctx, client, plan, dir, misses, events); err != nil {
			return err
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
	if parent.Err() != nil {
		return nil
	}
	return fmt.Errorf("monitor plan expired: %w", errPlan)
}

func probeReplicas(ctx context.Context, client *http.Client, plan approvedPlan) []replicaHealth {
	results := make(chan replicaHealth, len(plan.replicas))
	for _, r := range plan.replicas {
		go func() {
			probe, cancel := context.WithTimeout(ctx, providerTimeout)
			defer cancel()
			_, err := fetchPinned(probe, client, r.Provider, r.Location, plan.handoff(r))
			state := "unverified"
			switch {
			case err == nil && probe.Err() == nil:
				state = "healthy"
			case errors.Is(err, errReplicaMissing):
				state = "missing"
			case errors.Is(err, errProviderUnavailable):
				state = "unavailable"
			}
			results <- replicaHealth{r, state}
		}()
	}
	byProvider := make(map[string]replicaHealth, len(plan.replicas))
	for range plan.replicas {
		result := <-results
		byProvider[result.replica.Provider] = result
	}
	health := make([]replicaHealth, 0, len(plan.replicas))
	for _, r := range plan.replicas {
		health = append(health, byProvider[r.Provider])
	}
	return health
}

func monitorRound(ctx context.Context, client *http.Client, plan approvedPlan, dir *os.File, misses map[string]int, events *json.Encoder) error {
	health := probeReplicas(ctx, client, plan)
	if ctx.Err() != nil {
		return nil
	}
	var source replica
	for _, result := range health {
		provider := result.replica.Provider
		event := monitorEvent{Time: time.Now().UTC(), Plan: plan.planSHA, Provider: provider, Event: "probe", State: result.state}
		if err := events.Encode(event); err != nil {
			return err
		}
		if result.state != "missing" {
			misses[provider] = 0
			if result.state == "healthy" && source.Provider == "" {
				source = result.replica
			}
		} else if misses[provider] < 2 {
			misses[provider]++
		}
	}
	for _, result := range health {
		if ctx.Err() != nil {
			return nil
		}
		if misses[result.replica.Provider] == 2 {
			if err := monitorRepair(ctx, client, plan, dir, source, result.replica, events); err != nil {
				return err
			}
		}
	}
	return nil
}

func monitorRepair(ctx context.Context, client *http.Client, plan approvedPlan, dir *os.File, source, target replica, events *json.Encoder) error {
	prefix := plan.planSHA + "-" + target.Provider
	proposalName := prefix + ".repair.json"
	intentName := prefix + ".attempt"
	event := monitorEvent{Time: time.Now().UTC(), Plan: plan.planSHA, Provider: target.Provider, Event: "repair"}
	if exists, err := monitorFileExists(dir, proposalName); err != nil {
		return err
	} else if exists {
		event.State, event.Proposal = "awaiting_approval", proposalName
		return events.Encode(event)
	}
	if exists, err := monitorFileExists(dir, intentName); err != nil {
		return err
	} else if exists {
		event.State = "reconciliation_required"
		return events.Encode(event)
	}
	if source.Provider == "" {
		event.State = "no_approved_source"
		return events.Encode(event)
	}
	if !plan.expiresAt.After(time.Now().Add(repairTimeout + 2*providerTimeout)) {
		event.State = "expiry_too_close"
		return events.Encode(event)
	}
	data, err := readRepairSource(ctx, client, plan, source)
	if err != nil || ctx.Err() != nil {
		event.State = "source_unverified"
		return events.Encode(event)
	}
	if err := reserveRepair(dir, intentName); err != nil {
		return fmt.Errorf("record repair attempt: %w", err)
	}
	proposal, err := publishRepair(ctx, client, plan, target, data)
	if err != nil {
		event.State = "reconciliation_required"
		return events.Encode(event)
	}
	raw, err := json.Marshal(proposal)
	if err != nil {
		return err
	}
	if err := publishMonitorProposal(dir, proposalName, append(raw, '\n')); err != nil {
		return fmt.Errorf("publish repair proposal: %w", err)
	}
	event.State, event.Proposal = "awaiting_approval", proposalName
	return events.Encode(event)
}

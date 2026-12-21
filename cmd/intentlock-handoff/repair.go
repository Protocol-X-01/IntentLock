// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

const (
	repairSchema  = "intentlock.handoff.repair.v1"
	repairTimeout = 25 * time.Second
)

var errRepair = errors.New("invalid or independently unapproved handoff repair")

type repairProposal struct {
	Schema     string  `json:"schema"`
	BaseSHA256 string  `json:"base_plan_sha256"`
	Replica    replica `json:"replica"`
}

func loadPinnedPlan(args []string) (approvedPlan, error) {
	plan, err := loadPlan(args[:7])
	if err != nil {
		return approvedPlan{}, err
	}
	if plan.planSHA != args[7] {
		return approvedPlan{}, errRepair
	}
	return plan, nil
}

func (plan approvedPlan) replica(provider string) (replica, bool) {
	for _, r := range plan.replicas {
		if r.Provider == provider {
			return r, true
		}
	}
	return replica{}, false
}

func (plan approvedPlan) validReplacement(old, next replica) bool {
	originalVersion := old.Version
	old.Version = next.Version
	return old == next && next.Version != originalVersion && next.valid() && plan.handoff(next).valid(time.Now())
}

func runRepairWith(ctx context.Context, client *http.Client, args []string, out, audit io.Writer) error {
	if len(args) != 10 {
		return errors.New("usage: intentlock-handoff repair SHA256 RETAIN_THROUGH_UTC PLAN PUBLISHER_PUB VERIFIER_PUB PUBLISHER_SIG VERIFIER_SIG BASE_PLAN_SHA256 SOURCE TARGET")
	}
	plan, err := loadPinnedPlan(args)
	if err != nil {
		return err
	}
	source, sourceOK := plan.replica(args[8])
	target, targetOK := plan.replica(args[9])
	if !sourceOK || !targetOK || source.Provider == target.Provider {
		return errRepair
	}
	// Bound both the read and the mutation to the already-approved plan lifetime.
	ctx, cancel := context.WithDeadline(ctx, plan.expiresAt)
	defer cancel()
	data, err := readRepairSource(ctx, client, plan, source)
	if err != nil {
		return err
	}
	proposal, err := publishRepair(ctx, client, plan, target, data)
	if err != nil {
		return err
	}
	fmt.Fprintf(audit, "repair %s version verified and awaiting approval\n", target.Provider)
	return json.NewEncoder(out).Encode(proposal)
}

func readRepairSource(ctx context.Context, client *http.Client, plan approvedPlan, source replica) ([]byte, error) {
	read, stop := context.WithTimeout(ctx, providerTimeout)
	defer stop()
	data, err := fetchPinned(read, client, source.Provider, source.Location, plan.handoff(source))
	if err != nil {
		return nil, fmt.Errorf("repair source %s: %w", source.Provider, err)
	}
	return data, nil
}

func publishRepair(ctx context.Context, client *http.Client, plan approvedPlan, target replica, data []byte) (repairProposal, error) {
	if ctx.Err() != nil || !plan.expiresAt.After(time.Now()) {
		return repairProposal{}, errRepair
	}
	write, stop := context.WithTimeout(ctx, repairTimeout)
	version, err := stageReplica(write, client, target, plan.handoff(target), data)
	stop()
	if err != nil {
		return repairProposal{}, fmt.Errorf("repair destination %s: %w", target.Provider, err)
	}
	next := target
	next.Version = version
	if !plan.validReplacement(target, next) {
		return repairProposal{}, errRepair
	}
	read, stop := context.WithTimeout(ctx, providerTimeout)
	pinned, err := fetchPinned(read, client, next.Provider, next.Location, plan.handoff(next))
	stop()
	if err != nil {
		return repairProposal{}, fmt.Errorf("repair readback %s: %w", next.Provider, err)
	}
	if ctx.Err() != nil || !bytes.Equal(data, pinned) {
		return repairProposal{}, errRepair
	}
	return repairProposal{repairSchema, plan.planSHA, next}, nil
}

func readProposal(path, publisherSig, verifierSig string, plan approvedPlan) (replica, error) {
	raw, err := readPlanFile(path, maxPlanSize)
	if err != nil {
		return replica{}, errRepair
	}
	pub, pubErr := readSignature(publisherSig)
	ver, verErr := readSignature(verifierSig)
	var proposal repairProposal
	if pubErr != nil || verErr != nil || !ed25519.Verify(plan.publisher, raw, pub) ||
		!ed25519.Verify(plan.verifier, raw, ver) || json.Unmarshal(raw, &proposal) != nil {
		return replica{}, errRepair
	}
	compact := new(bytes.Buffer)
	canonical, err := json.Marshal(proposal)
	if err != nil || json.Compact(compact, raw) != nil || !bytes.Equal(compact.Bytes(), canonical) ||
		proposal.Schema != repairSchema || proposal.BaseSHA256 != plan.planSHA {
		return replica{}, errRepair
	}
	old, ok := plan.replica(proposal.Replica.Provider)
	if !ok || !plan.validReplacement(old, proposal.Replica) {
		return replica{}, errRepair
	}
	return proposal.Replica, nil
}

func runFailbackWith(ctx context.Context, client *http.Client, args []string, out, audit io.Writer) error {
	if len(args) != 11 {
		return errors.New("usage: intentlock-handoff failback SHA256 RETAIN_THROUGH_UTC PLAN PUBLISHER_PUB VERIFIER_PUB PUBLISHER_SIG VERIFIER_SIG BASE_PLAN_SHA256 PROPOSAL REPAIR_PUBLISHER_SIG REPAIR_VERIFIER_SIG")
	}
	plan, err := loadPinnedPlan(args)
	if err != nil {
		return err
	}
	repaired, err := readProposal(args[8], args[9], args[10], plan)
	if err != nil {
		return err
	}
	order := []replica{repaired}
	for _, r := range plan.replicas {
		if r.Provider != repaired.Provider {
			order = append(order, r)
		}
	}
	plan.replicas = order
	return releasePlan(ctx, client, plan, providerTimeout, out, audit)
}

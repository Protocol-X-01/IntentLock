// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"
)

type checkpointRequest struct {
	Nonce string
}

type ledgerCheckpoint struct {
	Root, Witness, Head, Nonce string
}

type signedCheckpoint struct {
	Checkpoint ledgerCheckpoint
	Proof      []byte
}

func checkAzureLedger(d *device, root, expected string) error {
	s, head, err := d.load()
	if err != nil {
		return err
	}
	if expected == "empty" {
		if head != "" {
			return errClosed
		}
		return checkEmptyAzureLedger(d.dir)
	}
	if !nonzero(expected) || head != expected || s.Root != root {
		return errClosed
	}
	return nil
}

func checkEmptyAzureLedger(dir *os.File) error {
	entries, err := dir.ReadDir(2)
	if err != nil && !errors.Is(err, io.EOF) {
		return errClosed
	}
	if len(entries) == 0 {
		return nil
	}
	if len(entries) != 1 || entries[0].Name() != "lost+found" || !entries[0].IsDir() {
		return errClosed
	}
	fsRecovery, err := secureOpen(filepath.Join(dir.Name(), "lost+found"), true)
	if err != nil {
		return errClosed
	}
	defer fsRecovery.Close()
	if items, err := fsRecovery.ReadDir(1); len(items) != 0 || !errors.Is(err, io.EOF) {
		return errClosed
	}
	return nil
}

func inspectAzureWitness(d *device, root, head string, state witnessLedger, in io.Reader) error {
	body, err := io.ReadAll(io.LimitReader(in, 513))
	if err != nil || len(body) > 512 {
		return errClosed
	}
	if len(body) == 0 {
		return emitWitness(application(state.Data))
	}
	var request checkpointRequest
	if !canonical(body, &request) || !nonzero(request.Nonce) || !nonzero(head) {
		return errClosed
	}
	cp := ledgerCheckpoint{Root: root, Witness: d.pub, Head: head, Nonce: request.Nonce}
	proof, err := d.sign(message("azure-ledger-checkpoint", cp))
	if err != nil {
		return err
	}
	return emitWitness(signedCheckpoint{Checkpoint: cp, Proof: proof})
}

func verifyAzureCheckpoint(c Council, root, witness, nonce string, raw []byte) (signedCheckpoint, error) {
	var reply signedCheckpoint
	if !canonical(raw, &reply) {
		return signedCheckpoint{}, errClosed
	}
	cp := reply.Checkpoint
	if cp.Root != root || cp.Witness != witness || cp.Nonce != nonce || !nonzero(cp.Head) ||
		!c.attested(witness, message("azure-ledger-checkpoint", cp), reply.Proof) {
		return signedCheckpoint{}, errClosed
	}
	return reply, nil
}

func requestAzureCheckpoint(slot, witness string) error {
	root := os.Getenv("IL18_PIN")
	c, err := council(root)
	if err != nil {
		return err
	}
	var rawNonce [32]byte
	if _, err := rand.Read(rawNonce[:]); err != nil {
		return err
	}
	nonce := hex.EncodeToString(rawNonce[:])
	payload, err := json.Marshal(checkpointRequest{Nonce: nonce})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw, err := protectedCall(ctx, c, root, witness, slot, payload)
	if err != nil {
		return err
	}
	cp, err := verifyAzureCheckpoint(c, root, witness, nonce, raw)
	if err != nil {
		return err
	}
	return emitWitness(cp)
}

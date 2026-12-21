// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"intentlock/azure-evidence/openhcl"
	"intentlock/azure-evidence/verification"
	"io"
	"os"
	"time"
)

func readBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s exceeds the evidence length limit", path)
	}
	return b, nil
}

func run(args []string) error {
	if len(args) != 9 {
		return errors.New("usage: azure-evidence policy.json boot.hcl fresh.hcl vcek.pem amd.crl quote.msg quote.sig snp-challenge-hex tpm-challenge-hex")
	}
	limits := []int64{openhcl.MaxEnvelopeSize, openhcl.MaxEnvelopeSize, openhcl.MaxEnvelopeSize, 16 << 10, 1 << 20, 4096, 1024}
	input := make([][]byte, len(limits))
	for i, limit := range limits {
		b, err := readBounded(args[i], limit)
		if err != nil {
			return err
		}
		input[i] = b
	}
	var p verification.Policy
	if err := json.Unmarshal(input[0], &p, json.RejectUnknownMembers(true)); err != nil {
		return err
	}
	snpNonce, err := hex.DecodeString(args[7])
	if err != nil {
		return err
	}
	quoteNonce, err := hex.DecodeString(args[8])
	if err != nil {
		return err
	}
	return verification.Verify(p, input[1], input[2], input[3], input[4], input[5], input[6], snpNonce, quoteNonce, time.Now())
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "Azure evidence refused:", err)
		os.Exit(1)
	}
	fmt.Println("Azure SNP and vTPM evidence verified against enrollment")
}

// Copyright 2026 Protocol-X. See LICENSE.
package openhcl

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/google/go-sev-guest/proto/sevsnp"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

const (
	reportIndex     tpm2.TPMHandle = 0x01400001
	requestIndex    tpm2.TPMHandle = 0x01400002
	akHandle        tpm2.TPMHandle = 0x81000003
	refreshDeadline                = 10 * time.Second
	pollInterval                   = 200 * time.Millisecond
)

type Evidence struct {
	Boot, Fresh, Quote, Signature []byte
}

type evidenceSource interface {
	envelope() ([]byte, error)
	request([64]byte) error
	quote([32]byte) ([]byte, []byte, error)
}

type azureTPM struct {
	transport.TPM
}

// Collect reads the current HCL envelope, requests a new SNP report from
// OpenHCL and quotes SHA-256 PCRs 7, 10 and 11. The caller must serialize access
// to this TPM. Only the relying verifier authenticates the result.
func Collect(ctx context.Context, device transport.TPM, snp [64]byte, nonce [32]byte) (Evidence, error) {
	ctx, cancel := context.WithTimeout(ctx, refreshDeadline)
	defer cancel()
	return collect(ctx, &azureTPM{device}, snp, nonce, pollInterval)
}

func collect(ctx context.Context, source evidenceSource, snp [64]byte, nonce [32]byte, interval time.Duration) (Evidence, error) {
	if snp == [64]byte{} || nonce == [32]byte{} {
		return Evidence{}, errors.New("missing independent verifier challenges")
	}
	if err := ctx.Err(); err != nil {
		return Evidence{}, err
	}
	boot, err := source.envelope()
	if err != nil {
		return Evidence{}, fmt.Errorf("read initial HCL envelope: %w", err)
	}
	bootReport, bootClaims, err := Parse(boot)
	if err != nil {
		return Evidence{}, fmt.Errorf("parse initial HCL envelope: %w", err)
	}
	if bootReport.GetVmpl() != 0 || !bootClaims.VM.SecureBoot || !bootClaims.VM.TPMEnabled || bootClaims.VM.ID == "" {
		return Evidence{}, errors.New("initial HCL envelope is missing required boot claims")
	}
	bootKey, err := bootClaims.AttestationKey()
	if err != nil {
		return Evidence{}, err
	}
	if matchesChallenge(bootClaims.UserData, snp) {
		return Evidence{}, errors.New("SNP challenge is already present before request")
	}
	if err := ctx.Err(); err != nil {
		return Evidence{}, err
	}
	if err := source.request(snp); err != nil {
		return Evidence{}, fmt.Errorf("request HCL evidence: %w", err)
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return Evidence{}, fmt.Errorf("HCL report refresh: %w", err)
		}
		fresh, err := source.envelope()
		if err != nil {
			return Evidence{}, fmt.Errorf("read refreshed HCL envelope: %w", err)
		}
		report, claims, err := Parse(fresh)
		// OpenHCL can replace the report while it is being read in chunks.
		// A mixed read fails the claim digest check and is discarded.
		if err == nil && matchesChallenge(claims.UserData, snp) {
			key, err := claims.AttestationKey()
			if err != nil {
				return Evidence{}, err
			}
			if !key.Equal(bootKey) || !sameBoot(bootReport, report, bootClaims, claims) {
				return Evidence{}, errors.New("HCL boot identity changed during collection")
			}
			if err := ctx.Err(); err != nil {
				return Evidence{}, err
			}
			quote, sig, err := source.quote(nonce)
			if err != nil {
				return Evidence{}, fmt.Errorf("quote vTPM boot PCRs: %w", err)
			}
			if err := ctx.Err(); err != nil {
				return Evidence{}, err
			}
			return Evidence{Boot: boot, Fresh: fresh, Quote: quote, Signature: sig}, nil
		}
		select {
		case <-ctx.Done():
			return Evidence{}, fmt.Errorf("HCL report refresh: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

func matchesChallenge(encoded string, expected [64]byte) bool {
	if len(encoded) != 128 {
		return false
	}
	data, err := hex.DecodeString(encoded)
	return err == nil && bytes.Equal(data, expected[:])
}

func sameBoot(first, second *sevsnp.Report, initial, current Claims) bool {
	return second.GetVmpl() == 0 && current.VM.SecureBoot && current.VM.TPMEnabled &&
		initial.VM.ID == current.VM.ID &&
		bytes.Equal(first.GetChipId(), second.GetChipId()) &&
		bytes.Equal(first.GetReportId(), second.GetReportId()) &&
		bytes.Equal(first.GetMeasurement(), second.GetMeasurement())
}

func (t *azureTPM) envelope() ([]byte, error) {
	result, err := (tpm2.NVReadPublic{NVIndex: reportIndex}).Execute(t.TPM)
	if err != nil {
		return nil, err
	}
	public, err := result.NVPublic.Contents()
	if err != nil {
		return nil, err
	}
	size := int(public.DataSize)
	if size <= claimsStart || size > MaxEnvelopeSize || !public.Attributes.OwnerRead {
		return nil, errors.New("unexpected HCL report NV index attributes")
	}
	name := tpm2.NamedHandle{Handle: reportIndex, Name: result.NVName}
	resultBytes := make([]byte, 0, size)
	for offset := 0; offset < size; {
		count := min(256, size-offset)
		read, err := (tpm2.NVRead{AuthHandle: tpm2.TPMRHOwner, NVIndex: name,
			Size: uint16(count), Offset: uint16(offset)}).Execute(t.TPM)
		if err != nil {
			return nil, err
		}
		if len(read.Data.Buffer) != count {
			return nil, errors.New("short HCL NV read")
		}
		resultBytes = append(resultBytes, read.Data.Buffer...)
		offset += count
	}
	return resultBytes, nil
}

func (t *azureTPM) request(nonce [64]byte) error {
	command := tpm2.NVReadPublic{NVIndex: requestIndex}
	result, err := command.Execute(t.TPM)
	if errors.Is(err, tpm2.TPMRCHandle) {
		define := tpm2.NVDefineSpace{AuthHandle: tpm2.TPMRHOwner, PublicInfo: tpm2.New2B(tpm2.TPMSNVPublic{
			NVIndex: requestIndex, NameAlg: tpm2.TPMAlgSHA256, DataSize: 64,
			Attributes: tpm2.TPMANV{OwnerRead: true, OwnerWrite: true},
		})}
		if _, err = define.Execute(t.TPM); err != nil {
			return err
		}
		result, err = command.Execute(t.TPM)
	}
	if err != nil {
		return err
	}
	public, err := result.NVPublic.Contents()
	if err != nil {
		return err
	}
	if public.DataSize != 64 || !public.Attributes.OwnerWrite || public.Attributes.WriteLocked {
		return errors.New("unexpected HCL request NV index attributes")
	}
	_, err = (tpm2.NVWrite{AuthHandle: tpm2.TPMRHOwner,
		NVIndex: tpm2.NamedHandle{Handle: requestIndex, Name: result.NVName},
		Data:    tpm2.TPM2BMaxNVBuffer{Buffer: nonce[:]}}).Execute(t.TPM)
	return err
}

func (t *azureTPM) quote(nonce [32]byte) ([]byte, []byte, error) {
	return t.quotePCRs(nonce[:], 7, 10, 11)
}

func QuoteWitnessPCRs(device transport.TPM, challenge [32]byte) ([]byte, []byte, error) {
	return (&azureTPM{device}).quotePCRs(challenge[:], 0, 2, 4, 7, 10, 11)
}

func (t *azureTPM) quotePCRs(nonce []byte, pcrs ...uint) ([]byte, []byte, error) {
	public, err := (tpm2.ReadPublic{ObjectHandle: akHandle}).Execute(t.TPM)
	if err != nil {
		return nil, nil, err
	}
	response, err := (tpm2.Quote{
		SignHandle:     tpm2.AuthHandle{Handle: akHandle, Name: public.Name, Auth: tpm2.PasswordAuth(nil)},
		QualifyingData: tpm2.TPM2BData{Buffer: nonce},
		InScheme:       tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
		PCRSelect: tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{
			{Hash: tpm2.TPMAlgSHA256, PCRSelect: tpm2.PCClientCompatible.PCRs(pcrs...)},
		}},
	}).Execute(t.TPM)
	if err != nil {
		return nil, nil, err
	}
	return response.Quoted.Bytes(), tpm2.Marshal(response.Signature), nil
}

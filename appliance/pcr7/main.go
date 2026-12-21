// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/google/go-attestation/attest"
)

type reference struct {
	SecurePrefix string
	SecureTail   []string
}

func enabledEvent() []byte {
	guid, _ := hex.DecodeString("61dfe48bca93d211aa0d00e098032b8c")
	raw := binary.LittleEndian.AppendUint64(guid, 10)
	raw = binary.LittleEndian.AppendUint64(raw, 1)
	for _, v := range "SecureBoot" {
		raw = binary.LittleEndian.AppendUint16(raw, uint16(v))
	}
	return append(raw, 1)
}

func replay(events []attest.Event, pcr []byte) (reference, error) {
	var out reference
	current := make([]byte, 32)
	out.SecureTail = []string{}
	marker := enabledEvent()
	for _, event := range events {
		if event.Index != 7 || len(event.Digest) != 32 {
			return reference{}, errors.New("invalid SHA-256 PCR 7 event")
		}
		if uint32(event.Type) == 0x80000001 && bytes.Equal(event.Data, marker) {
			digest := sha256.Sum256(marker)
			if out.SecurePrefix != "" || !bytes.Equal(event.Digest, digest[:]) {
				return reference{}, errors.New("duplicate or invalid SecureBoot event")
			}
			out.SecurePrefix = hex.EncodeToString(current)
		} else if out.SecurePrefix != "" {
			out.SecureTail = append(out.SecureTail, hex.EncodeToString(event.Digest))
		}
		next := sha256.Sum256(append(current, event.Digest...))
		current = next[:]
	}
	if out.SecurePrefix == "" || len(out.SecureTail) > 32 || !bytes.Equal(current, pcr) {
		return reference{}, errors.New("enabled SecureBoot event missing, excessive tail or PCR replay mismatch")
	}
	return out, nil
}

func derive(raw, pcr []byte) (reference, error) {
	parsed, e := attest.ParseEventLog(raw)
	if e != nil {
		return reference{}, e
	}
	events, e := parsed.Verify([]attest.PCR{{Index: 7, Digest: pcr, DigestAlg: crypto.SHA256}})
	if e != nil {
		return reference{}, e
	}
	state, e := attest.ParseSecurebootState(events)
	if e != nil {
		return reference{}, e
	}
	if !state.Enabled {
		return reference{}, errors.New("Secure Boot disabled")
	}
	return replay(events, pcr)
}

func run() error {
	if len(os.Args) != 3 {
		return errors.New("usage: pcr7 event-log independently-authenticated-pcr7-hex")
	}
	pcr, e := hex.DecodeString(os.Args[2])
	if e != nil || len(pcr) != 32 {
		return errors.New("expected 32-byte SHA-256 PCR")
	}
	f, e := os.Open(os.Args[1])
	if e != nil {
		return e
	}
	defer f.Close()
	const limit = 4 << 20
	raw, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil || len(raw) > limit {
		return errors.New("cannot read a bounded event log")
	}
	result, e := derive(raw, pcr)
	if e != nil {
		return e
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}

func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}

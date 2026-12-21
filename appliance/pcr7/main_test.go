// Copyright 2026 Protocol-X.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/google/go-attestation/attest"
)

func measured(typ uint32, data []byte) attest.Event {
	digest := sha256.Sum256(data)
	return attest.Event{Index: 7, Type: attest.EventType(typ), Data: data, Digest: digest[:]}
}
func referencePCR(events []attest.Event) []byte {
	var pcr [32]byte
	for _, event := range events {
		pcr = sha256.Sum256(append(pcr[:], event.Digest...))
	}
	return pcr[:]
}
func TestSecureBootOrdering(t *testing.T) {
	earlier := measured(0x80000001, []byte("earlier config event"))
	enabled := measured(0x80000001, enabledEvent())
	later := measured(4, make([]byte, 4))
	events := []attest.Event{earlier, enabled, later}
	got, e := replay(events, referencePCR(events))
	if e != nil || got.SecurePrefix != hex.EncodeToString(referencePCR(events[:1])) || len(got.SecureTail) != 1 || got.SecureTail[0] != hex.EncodeToString(later.Digest) {
		t.Fatal(got, e)
	}
	disabled := enabledEvent()
	disabled[len(disabled)-1] = 0
	for _, changed := range [][]attest.Event{
		{earlier, measured(0x80000001, disabled), later},
		{earlier, enabled, enabled, later},
		{earlier, measured(4, enabledEvent()), later},
	} {
		if _, e = replay(changed, referencePCR(changed)); e == nil {
			t.Fatal("unsafe log accepted")
		}
	}
	if _, e = replay(events, make([]byte, 32)); e == nil {
		t.Fatal("mismatched PCR")
	}
}

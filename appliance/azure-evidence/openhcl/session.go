// Copyright 2026 Protocol-X. See LICENSE.
package openhcl

import (
	"crypto/tls"
	"errors"
)

type Challenges struct {
	SNP [64]byte
	TPM [32]byte
}

// SessionChallenges binds both hardware requests to one completed TLS 1.3
// handshake, the approved image manifest and a fresh relying-party nonce.
// Peers must authenticate and authorize the session before using the evidence.
func SessionChallenges(state tls.ConnectionState, manifest, nonce [32]byte) (Challenges, error) {
	if !state.HandshakeComplete || state.Version != tls.VersionTLS13 ||
		manifest == [32]byte{} || nonce == [32]byte{} {
		return Challenges{}, errors.New("expected completed TLS 1.3 and nonzero manifest and nonce")
	}
	var scope [64]byte
	copy(scope[:32], manifest[:])
	copy(scope[32:], nonce[:])
	snp, err := state.ExportKeyingMaterial("EXPORTER-IntentLock-Azure-SNP-v1", scope[:], 64)
	if err != nil {
		return Challenges{}, err
	}
	tpm, err := state.ExportKeyingMaterial("EXPORTER-IntentLock-Azure-TPM-v1", scope[:], 32)
	if err != nil {
		return Challenges{}, err
	}
	return Challenges{SNP: [64]byte(snp), TPM: [32]byte(tpm)}, nil
}

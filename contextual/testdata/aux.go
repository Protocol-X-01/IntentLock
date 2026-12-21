// Copyright 2026 Protocol-X. See LICENSE.
package semantic

import (
	_ "embed"
	"intentlock/internal/evaluation"
)

//go:embed assets/context.bin
var adapter []byte

// LoadContext reconstructs the exact second checkpoint using frozen word
// embeddings. Verify the whole result before decoding any tensor offsets.
func LoadContext() (*Model, error) { return assemble(weights, adapter) }
func assemble(base, extra []byte) (*Model, error) {
	if wordEnd > len(base) || insertAt > len(extra) || len(extra) != len(adapter) {
		return nil, ErrModel
	}
	b := make([]byte, 0, len(extra)+wordEnd-wordStart)
	b = append(b, extra[:insertAt]...)
	b = append(b, base[wordStart:wordEnd]...)
	b = append(b, extra[insertAt:]...)
	return loadPinned(b, vocabulary, evaluation.ContextDigest, contextReference)
}

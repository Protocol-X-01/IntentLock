// Copyright 2026 Protocol-X. See LICENSE.
package verification

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
)

type ContinuityPins struct {
	Enrollment, Instance string
}

// Pins commits the stable Azure identity and all reviewed platform settings.
// The exact report ID still belongs to the separately reviewed boot enrollment.
func (p Policy) Pins() (ContinuityPins, error) {
	if p.VMUniqueID == "" {
		return ContinuityPins{}, errors.New("missing Azure VM identity")
	}
	if _, err := decodeHex("boot report ID", p.ReportID, 32, true); err != nil {
		return ContinuityPins{}, err
	}
	p.ReportID = ""
	raw, err := json.Marshal(p)
	if err != nil {
		return ContinuityPins{}, err
	}
	return ContinuityPins{
		Enrollment: fmt.Sprintf("%x", sha256.Sum256(append([]byte("IntentLock/Azure/Continuity/v1\x00"), raw...))),
		Instance:   fmt.Sprintf("%x", sha256.Sum256([]byte("IntentLock/Azure/VM/v1\x00"+p.VMUniqueID))),
	}, nil
}

// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"time"
)

type envelope struct {
	Profile, Previous string
	Issued            int64
	Index             uint64
	Facts             Facts
}

func (j *Journal) ingest(ctx context.Context, pin, file, monitor string) error {
	raw, e := readPrivate(file, 4096)
	sig, se := readPrivate(file+".sig", 64)
	key, ke := hex.DecodeString(monitor)
	var m envelope
	if e != nil || se != nil || ke != nil || !canonical(raw, &m) || m.Profile != pin || m.Previous != j.prev || !ed25519.Verify(key, append([]byte("IntentLock/G6/event/v1\n"), raw...), sig) {
		return errClosed
	}
	c, e := j.load(ctx)
	now := time.Now().Unix()
	if e != nil || m.Index != c.Count+1 || m.Issued > now || m.Issued < now-300 || m.Issued < c.Updated {
		return errClosed
	}
	d, e := c.appendEvent(m.Facts, m.Issued)
	if e != nil {
		return errClosed
	}
	d.Receipt, e = j.commit(ctx, &c)
	if e != nil {
		return errClosed
	}
	return json.NewEncoder(os.Stdout).Encode(d)
}

//go:build replay

// Copyright 2026 Protocol-X. Offline scoring only, with projected registry facts.
package main

import (
	"encoding/json"
	"io"
	"os"
)

type scenario struct {
	Task     string
	Identity Identity
	Plan     Plan
	Claims   Claims
	History  Label
}

func main() {
	dec, enc := json.NewDecoder(os.Stdin), json.NewEncoder(os.Stdout)
	for {
		var s scenario
		if e := dec.Decode(&s); e == io.EOF {
			return
		} else if e != nil {
			panic("input")
		}
		reason := evaluate(s.Identity, s.Plan, s.Claims, s.History, s.Task)
		if enc.Encode(reason) != nil {
			panic("output")
		}
	}
}

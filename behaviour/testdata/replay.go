//go:build replay

// Copyright 2026 Protocol-X. Offline evaluation binary only.
package main

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
)

func main() {
	r := json.NewDecoder(bufio.NewReader(os.Stdin))
	w := json.NewEncoder(os.Stdout)
	for {
		var a []Facts
		if e := r.Decode(&a); e == io.EOF {
			return
		} else if e != nil || len(a) > 512 {
			panic("invalid replay")
		}
		var out []verdict
		var c checkpoint
		for i, f := range a {
			now := int64(2000000 + i*3600)
			d, e := c.appendEvent(f, now)
			if e != nil {
				panic(e)
			}
			raw, _ := json.Marshal(c)
			c = checkpoint{}
			if !canonical(raw, &c) || !c.valid("", now) {
				panic("state")
			}
			out = append(out, d)
		}
		if w.Encode(out) != nil {
			panic("write")
		}
	}
}

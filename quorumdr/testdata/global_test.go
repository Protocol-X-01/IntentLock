// Copyright 2026 Protocol-X.
package main

import (
	"encoding/json"
	"fmt"
	"testing"
)

func TestCouncilBoundaries(t *testing.T) {
	node := func(i int) Node {
		u := func(j int) string { return fmt.Sprintf("https://n%d.example:%d", i, 2379+j) }
		return Node{uint64(i), hash([]byte(u(0))), []string{u(0), u(1), u(2)}}
	}
	c := Council{node(1), node(2), []string{hash([]byte("A")), hash([]byte("B"))}, []Node{node(3), node(4), node(5), node(6)}, []string{hash([]byte("X")), hash([]byte("Y")), hash([]byte("Z"))}}
	if !c.valid() {
		t.Fatal("valid council")
	}
	for _, change := range []func(*Council){
		func(q *Council) { q.Spare.Cluster = q.Primary.Cluster },
		func(q *Council) { q.Spare.CA = q.Mirrors[1].CA },
		func(q *Council) { q.Mirrors[1].Endpoints = q.Primary.Endpoints },
		func(q *Council) { q.Mirrors = q.Mirrors[:3] },
		func(q *Council) { q.Clients[1] = q.Custodians[1] },
		func(q *Council) { q.Custodians[1] = q.Custodians[0] },
		func(q *Council) { q.Mirrors[3].Endpoints[0] = "http://untrusted.example:2379" },
	} {
		raw, _ := json.Marshal(c)
		var q Council
		if json.Unmarshal(raw, &q) != nil {
			t.Fatal("test data")
		}
		change(&q)
		if q.valid() {
			t.Fatal("unsafe council")
		}
	}
	for mask := 0; mask < 16; mask++ {
		n := 0
		for i := 0; i < 4; i++ {
			if mask&(1<<i) != 0 {
				n++
			}
		}
		if c.quorum(func(i int, _ Node) bool { return mask&(1<<i) != 0 }) != (n >= 3) {
			t.Fatal(mask)
		}
	}
}
func sampleImage(key, value string, version, lease int, more bool, count int) []byte {
	kv := map[string]any{"key": []byte(key), "value": []byte(value), "version": version, "lease": lease}
	b, _ := json.Marshal(map[string]any{"Response": map[string]any{"response_range": map[string]any{"count": count, "more": more, "kvs": []any{kv}}}})
	return b
}
func TestSnapshotRejections(t *testing.T) {
	k := "/il15/consent/" + hash([]byte("profile"))
	var data image
	if !decodeImage(sampleImage(k, "stopped", 1, 0, false, 1), &data) || data[k] != "stopped" {
		t.Fatal("lost withdrawal")
	}
	for _, bad := range [][]byte{
		sampleImage(k, "stopped", 2, 0, false, 1), sampleImage(k, "stopped", 1, 1, false, 1),
		sampleImage(k, "stopped", 1, 0, true, 1), sampleImage(k, "stopped", 1, 0, false, 2),
		sampleImage(k, "stopped\n", 1, 0, false, 1), sampleImage(k+"\n", "stopped", 1, 0, false, 1),
		sampleImage("/il14/identity/"+hash(nil), "stopped", 1, 0, false, 1),
		sampleImage("/il15/transfer/"+hash(nil)+"/0/active", "garbage", 1, 0, false, 1),
	} {
		if decodeImage(bad, &data) {
			t.Fatal("unsafe snapshot")
		}
	}
}
func FuzzWitnessImage(f *testing.F) {
	f.Add(sampleImage("/il15/identity/"+hash(nil), "stopped", 1, 0, false, 1))
	f.Add([]byte("{}"))
	f.Add([]byte("null"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<20 {
			return
		}
		var data image
		if decodeImage(b, &data) && (len(data) == 0 || len(data) > 4096) {
			t.Fatal("invalid size")
		}
	})
}

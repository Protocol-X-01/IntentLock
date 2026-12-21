// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type challenge struct {
	Root, Roster, Nonce, Body string
	Index                     int
	Scan                      bool
}
type answer struct {
	Data      image
	Signature []byte
}

func message(kind string, obj any) []byte {
	b, _ := json.Marshal(obj)
	return append([]byte("IntentLock/G16/"+kind+"/v1\n"), b...)
}
func witnessProof(q challenge, data image) []byte {
	return message("transaction", []string{digestJSON(q), digestJSON(data)})
}
func mirrorCall(ctx context.Context, n Node, slot, body string, out *image) bool {
	root := os.Getenv("IL16_PIN")
	c, e := council(root)
	if e != nil {
		return false
	}
	i, e := strconv.Atoi(slot)
	if e != nil || i < 0 || i >= 4 || digestJSON(n) != digestJSON(c.Mirrors[i]) {
		return false
	}
	r, e := c.roster(root)
	if e != nil {
		return false
	}
	var salt [32]byte
	if _, e = rand.Read(salt[:]); e != nil {
		return false
	}
	q := challenge{root, r.Head, hex.EncodeToString(salt[:]), body, i, out != nil}
	raw, _ := json.Marshal(q)
	base := os.Getenv("IL16_MIRRORS")
	if !absolute(base) {
		return false
	}
	sub, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(sub, filepath.Join(base, slot))
	cmd.Stdin = bytes.NewReader(raw)
	cmd.Env = []string{"LANG=C", "PATH=/usr/bin:/bin"}
	cmd.WaitDelay = 200 * time.Millisecond
	var b bounded
	cmd.Stdout = &b
	var a answer
	if cmd.Run() != nil || sub.Err() != nil || !canonical(b.buf.Bytes(), &a) || (out != nil) != (a.Data != nil) || !verifyTPM(r.Keys[i], witnessProof(q, a.Data), a.Signature) {
		return false
	}
	if out != nil {
		*out = a.Data
	}
	return true
}

var cmpLine = regexp.MustCompile(`^(version|value)\("(/il16/[a-z0-9/]+)"\) = "([0-9a-z:]+)"$`)

func allowed(role, k, v string) bool {
	switch role {
	case "broker":
		return slotPattern.MatchString(k) && receipt.MatchString(v)
	case "consent", "identity":
		return stopPattern.MatchString(k) && strings.HasPrefix(k, "/il16/"+role+"/") && v == "stopped"
	case "transfer":
		return movePattern.MatchString(k) && nonzero(v)
	case "seal":
		return (k == sealKey || k == activeKey) && nonzero(v)
	}
	return false
}

// Interpret a strict subset locally. No request text is executed or forwarded.
func applyWitness(role string, q challenge, s *witnessLedger) (bool, error) {
	if !nonzero(q.Nonce) || q.Root != s.Root || q.Roster != s.Roster || q.Index != s.Index || s.Locked != "" || len(q.Body) > 32768 || s.Data[policyKey] != s.Root {
		return false, errClosed
	}
	if role != "broker" && role != "observer" && role != "transfer" && role != "identity" && role != "consent" && role != "seal" {
		return false, errClosed
	}
	if !strings.HasSuffix(q.Body, "\n\n") {
		return false, errClosed
	}
	parts := strings.Split(strings.TrimSuffix(q.Body, "\n"), "\n\n")
	if len(parts) != 3 || !strings.HasPrefix(parts[0], strings.TrimSuffix(exact(policyKey, s.Root), "\n")) || !strings.HasPrefix(parts[2], "get ") || strings.Count(parts[2], "\n") != 1 {
		return false, errClosed
	}
	for _, line := range strings.Split(parts[0], "\n") {
		m := cmpLine.FindStringSubmatch(line)
		if m == nil {
			return false, errClosed
		}
		v, exists := s.Data[m[2]]
		if m[1] == "version" {
			if m[3] != "0" && m[3] != "1" || exists != (m[3] == "1") {
				return false, errClosed
			}
		} else if !exists || m[3] != v {
			return false, errClosed
		}
	}
	if q.Scan {
		if role != "seal" || parts[1] != "get /il16/ --prefix" || s.Data[sealKey] == "" {
			return false, errClosed
		}
		return false, nil
	}
	op := strings.Split(parts[1], " ")
	if len(op) == 2 && op[0] == "get" && parts[2] == parts[1]+"\n" {
		return false, nil
	}
	if len(op) != 3 || op[0] != "put" || !allowed(role, op[1], op[2]) || parts[2] != "get "+op[1]+"\n" || s.Data[op[1]] != "" || !strings.Contains("\n"+parts[0]+"\n", "\n"+absent(op[1])) {
		return false, errClosed
	}
	if role != "seal" && (s.Data[sealKey] != "") != (s.Data[activeKey] != "") {
		return false, errClosed
	}
	if role == "seal" && (op[1] == activeKey) != (s.Data[sealKey] != "") {
		return false, errClosed
	}
	s.Data[op[1]] = op[2]
	return true, nil
}
func emitWitness(v any) error {
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	_, e = os.Stdout.Write(b)
	return e
}
func service(args []string) error {
	if len(args) != 3 {
		return errClosed
	}
	path, mode, role := args[0], args[1], args[2]
	var d device
	defer d.close()
	if e := d.open(path, mode); e != nil {
		return e
	}
	if role == "identity-key" {
		_, e := fmt.Println(d.pub)
		return e
	}
	raw, e := readPrivate(filepath.Join(path, "policy"), 16384)
	var c Council
	if e != nil || !canonical(raw, &c) || !c.valid() {
		return errClosed
	}
	root := hash(raw)
	s, head, e := d.load()
	if e != nil || head != "" && s.Root != root {
		return errClosed
	}
	if role == "init" {
		if head != "" {
			return errClosed
		}
		for i, pub := range c.Hardware {
			if pub == d.pub {
				return d.save(witnessLedger{Root: root, Index: i, Roster: root, Data: image{policyKey: root, guard: strconv.FormatUint(c.Mirrors[i].Cluster, 10)}}, "")
			}
		}
		return errClosed
	}
	if role == "inspect" && head != "" {
		return emitWitness(application(s.Data))
	}
	b, e := io.ReadAll(io.LimitReader(os.Stdin, deviceLimit+1))
	if e != nil || len(b) > deviceLimit {
		return errClosed
	}
	if role == "candidate" || role == "lock" || role == "join" || role == "commit" {
		return d.rotate(role, c, root, s, head, b)
	}
	var q challenge
	if head == "" || !canonical(b, &q) {
		return errClosed
	}
	changed, e := applyWitness(role, q, &s)
	if e != nil {
		return e
	}
	if changed && d.save(s, head) != nil {
		return errClosed
	}
	var a answer
	if q.Scan {
		a.Data = s.Data
	}
	a.Signature, e = d.sign(witnessProof(q, a.Data))
	if e != nil {
		return e
	}
	return emitWitness(a)
}

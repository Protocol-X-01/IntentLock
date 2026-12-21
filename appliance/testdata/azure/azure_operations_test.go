// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"intentlock/azure-evidence/openhcl"
	"intentlock/azure-evidence/verification"
)

func TestAzureOperationEndpoint(t *testing.T) {
	local := netip.MustParsePrefix("10.71.0.4/24")
	for _, scenario := range []struct {
		addr, port string
		ok         bool
	}{
		{"10.71.0.6", "7444", true}, {"10.71.0.6", "0", false}, {"10.71.0.6", "07444", false},
		{"10.71.0.6", "65536", false}, {"10.71.0.4", "7444", false}, {"10.71.0.0", "7444", false},
		{"10.71.0.255", "7444", false}, {"10.72.0.6", "7444", false}, {"::1", "7444", false},
	} {
		bind, operator, err := (azureBootPolicy{Operator: scenario.addr, OperationPort: scenario.port}).operationEndpoint(local)
		if (err == nil) != scenario.ok || scenario.ok && (bind.String() != "10.71.0.4:7444" || operator.String() != scenario.addr) {
			t.Fatalf("unexpected operator endpoint %s %s: %v", scenario.addr, scenario.port, err)
		}
	}
}

func TestAzureOperationSourceBinding(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	calls := make(chan struct{}, 2)
	done := make(chan error, 1)
	go func() {
		done <- serveAzureOperator(listener, netip.MustParseAddr("127.0.0.2"), func(net.Conn) error {
			calls <- struct{}{}
			return nil
		})
	}()
	t.Cleanup(func() {
		listener.Close()
		<-done
	})
	for _, source := range []string{"127.0.0.1:0", "127.0.0.2:0"} {
		conn, err := net.DialTCP("tcp4", net.TCPAddrFromAddrPort(netip.MustParseAddrPort(source)), listener.Addr().(*net.TCPAddr))
		if err != nil {
			t.Fatal(err)
		}
		if err := conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			conn.Close()
			t.Fatal(err)
		}
		_, err = conn.Read(make([]byte, 1))
		conn.Close()
		if err == nil {
			t.Fatal("listener wrote unexpected bytes")
		}
		if e, ok := err.(net.Error); ok && e.Timeout() {
			t.Fatal("listener did not close connection")
		}
	}
	if len(calls) != 1 {
		t.Fatalf("unexpected number of admitted sources: %d", len(calls))
	}
}

func TestAzureOperationChannel(t *testing.T) {
	allowed, caller, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, other, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, req := sampleWitness()
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	g := sampleGuest(t)
	g.AzureEnrollment = strings.Repeat("a1", 32)
	shield := Shield{Roles: map[string]string{"consent": hex.EncodeToString(allowed)}}
	var capture []byte
	for _, scenario := range []struct {
		name    string
		key     ed25519.PrivateKey
		root    string
		replay  bool
		mutate  bool
		timeout bool
		ok      bool
	}{
		{name: "authorized role applies the witness interpreter", key: caller, root: req.Root, ok: true},
		{name: "replayed evidence from another TLS session", key: caller, root: req.Root, replay: true},
		{name: "wrong council binding", key: caller, root: hash(nil)},
		{name: "unknown caller role", key: other, root: req.Root},
		{name: "substituted report", key: caller, root: req.Root, mutate: true},
		{name: "collector deadline", key: caller, root: req.Root, timeout: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			client, guest := net.Pipe()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			if scenario.timeout {
				cancel()
			}
			defer client.Close()
			_ = client.SetDeadline(time.Now().Add(2 * time.Second))
			done := make(chan error, 1)
			var invoked atomic.Int32
			state, _ := sampleWitness()
			go func() {
				defer guest.Close()
				done <- azureOperationSession(ctx, guest, shield, req.Root, g.Witness,
					func(ctx context.Context, binding [64]byte) ([]byte, error) {
						if err := ctx.Err(); err != nil {
							return nil, err
						}
						if scenario.replay {
							return capture, nil
						}
						ch := operationChallenges(binding)
						// Exercise a provider-sized evidence frame. This comparison
						// stands in for signature verification only in this test.
						raw := append(ch.SNP[:], make([]byte, 6400)...)
						if scenario.mutate {
							raw[0] ^= 1
						}
						if scenario.ok {
							capture = bytes.Clone(raw)
						}
						return raw, nil
					}, func(_ context.Context, role string, raw []byte) ([]byte, error) {
						invoked.Add(1)
						var q challenge
						if !canonical(raw, &q) {
							return nil, errors.New("wrong payload")
						}
						if changed, err := applyWitness(role, q, &state); err != nil || !changed {
							return nil, errors.New("witness transaction refused")
						}
						return []byte("accepted"), nil
					})
			}()
			out, err := clientExchange(client, g, scenario.root, scenario.key, body,
				func(_ Guest, raw []byte, binding [64]byte) bool {
					ch := operationChallenges(binding)
					return len(raw) == 6464 && bytes.Equal(raw[:64], ch.SNP[:])
				})
			client.Close()
			serverErr := <-done
			if scenario.ok {
				if err != nil || serverErr != nil || string(out) != "accepted" || invoked.Load() != 1 || len(state.Data) != 2 {
					t.Fatalf("authorized witness request failed: client=%v guest=%v", err, serverErr)
				}
			} else if err == nil || serverErr == nil || len(out) != 0 || invoked.Load() != 0 || len(state.Data) != 1 {
				t.Fatalf("refused request reached witness: client=%v guest=%v", err, serverErr)
			}
		})
	}
}

func TestAzureOperationEnrollmentPin(t *testing.T) {
	dir := t.TempDir()
	g := sampleGuest(t)
	g.IDKey, g.AuthorKey = "", ""
	g.MinSVN, g.MinTCB, g.MinBuild, g.MinVersion = 0, 0, 0, 0
	p := verification.Policy{Product: g.Product, Chip: g.Chip, ReportID: g.Instance, Measurement: g.Launch, VCEKSHA256: g.VCEK}

	write := func(p verification.Policy) string {
		t.Helper()
		raw, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		pin := hash(raw)
		if err := os.WriteFile(filepath.Join(dir, pin+".json"), raw, 0600); err != nil {
			t.Fatal(err)
		}
		return pin
	}
	g.AzureEnrollment = write(p)
	if _, err := readOperationEnrollment(g, dir); err != nil {
		t.Fatal(err)
	}
	other := p
	other.ReportID = hash(nil)
	g.AzureEnrollment = write(other)
	if _, err := readOperationEnrollment(g, dir); err == nil {
		t.Fatal("pinned enrollment with inconsistent guest identity accepted")
	}
	tampered := p
	tampered.PCR11 = hash(nil)
	g.AzureEnrollment = write(p)
	raw, err := json.Marshal(tampered)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, g.AzureEnrollment+".json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readOperationEnrollment(g, dir); err == nil {
		t.Fatal("substituted pinned enrollment accepted")
	}
}

func TestAzureOperationContinuityPin(t *testing.T) {
	dir := t.TempDir()
	g := sampleGuest(t)
	g.IDKey, g.AuthorKey = "", ""
	g.MinSVN, g.MinTCB, g.MinBuild, g.MinVersion = 0, 0, 0, 0
	p := verification.Policy{VMUniqueID: "same-vm", Product: g.Product, Chip: g.Chip,
		ReportID: g.Instance, Measurement: g.Launch, VCEKSHA256: g.VCEK,
		AKSHA256: hash([]byte("protected TPM"))}
	pins, err := p.Pins()
	if err != nil {
		t.Fatal(err)
	}
	g.AzureContinuity, g.Instance = pins.Enrollment, pins.Instance
	path := filepath.Join(dir, pins.Enrollment+".json")
	write := func(policy verification.Policy) {
		t.Helper()
		raw, err := json.Marshal(policy)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	p.ReportID = hash([]byte("different authenticated boot"))
	write(p)
	if selected, err := readOperationEnrollment(g, dir); err != nil || selected.ReportID != p.ReportID {
		t.Fatal("new exact boot ID was not preserved for operation quote verification")
	}
	p.AKSHA256 = hash([]byte("different TPM"))
	write(p)
	if _, err := readOperationEnrollment(g, dir); err == nil {
		t.Fatal("changed protected TPM was admitted under the stable policy")
	}
}

func TestAzureOperationRejectsRetainedHardwareEvidence(t *testing.T) {
	dir := os.Getenv("IL_AZURE_EVIDENCE_FIXTURE")
	if dir == "" {
		t.Skip("set IL_AZURE_EVIDENCE_FIXTURE to a private retained Azure probe")
	}
	read := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	enrollment, endorsements := t.TempDir(), t.TempDir()
	t.Setenv("IL19_AZURE_ENROLLMENTS", enrollment)
	t.Setenv("IL18_ENDORSEMENTS", endorsements)
	raw := read("offline-lab-policy.json")
	var p verification.Policy
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	g := sampleGuest(t)
	g.Product, g.Chip, g.Instance, g.Launch, g.VCEK = p.Product, p.Chip, p.ReportID, p.Measurement, p.VCEKSHA256
	g.AzureEnrollment, g.IDKey, g.AuthorKey = hash(raw), "", ""
	g.MinSVN, g.MinTCB, g.MinBuild, g.MinVersion = 0, 0, 0, 0
	for path, b := range map[string][]byte{
		filepath.Join(enrollment, g.AzureEnrollment+".json"): raw,
		filepath.Join(endorsements, p.VCEKSHA256+".der"):     read("amd-kds/vcek.pem"),
		filepath.Join(endorsements, p.Product+".crl"):        read("amd-kds/" + p.Product + ".crl"),
	} {
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	e := openhcl.Evidence{Boot: read("boot.hcl"), Fresh: read("b.fresh.hcl"), Quote: read("quote.msg"), Signature: read("quote.sig")}
	raw, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := readOperationEnrollment(g, enrollment); err != nil {
		t.Fatal(err)
	}
	nonce := func(path string) []byte {
		t.Helper()
		b, err := hex.DecodeString(strings.TrimSpace(string(read(path))))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	control := openhcl.Challenges{SNP: [64]byte(nonce("report-b.nonce")), TPM: [32]byte(nonce("quote.nonce"))}
	if err := checkAzureOperationEvidence(g, raw, control); err != nil {
		t.Fatalf("captured positive control: %v", err)
	}
	if err := checkAzureOperationEvidence(g, raw, operationChallenges([64]byte{99})); err == nil ||
		!strings.Contains(err.Error(), "does not bind the verifier challenge") {
		t.Fatalf("wrong replay result: %v", err)
	}
}

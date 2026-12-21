// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/json/v2"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"time"

	"github.com/google/go-tpm/tpm2/transport"
	"golang.org/x/sys/unix"

	"intentlock/azure-evidence/openhcl"
	"intentlock/azure-evidence/verification"
)

const azureOperationLimit = 32 << 10
const azureOperationTimeout = 20 * time.Second

func (p azureBootPolicy) operationEndpoint(local netip.Prefix) (netip.AddrPort, netip.Addr, error) {
	port, err := strconv.ParseUint(p.OperationPort, 10, 16)
	if err != nil || port == 0 || strconv.FormatUint(port, 10) != p.OperationPort {
		return netip.AddrPort{}, netip.Addr{}, errClosed
	}
	operator, err := netip.ParseAddr(p.Operator)
	if err != nil || !operator.Is4() || !operator.IsPrivate() || !local.Contains(operator) ||
		operator == local.Addr() || operator == local.Masked().Addr() {
		return netip.AddrPort{}, netip.Addr{}, errClosed
	}
	mask := net.CIDRMask(local.Bits(), 32)
	ip := operator.As4()
	var broadcast = true
	for i, b := range ip {
		broadcast = broadcast && b|mask[i] == 255
	}
	if broadcast {
		return netip.AddrPort{}, netip.Addr{}, errClosed
	}
	return netip.AddrPortFrom(local.Addr(), uint16(port)), operator, nil
}

func operationEvidenceLimit(g Guest) int {
	if g.azureBound() {
		return azureOperationLimit
	}
	return 4096
}

func operationTimeout(g Guest) time.Duration {
	if g.azureBound() {
		return azureOperationTimeout + 5*time.Second
	}
	return 10 * time.Second
}

func operationChallenges(binding [64]byte) openhcl.Challenges {
	return openhcl.Challenges{
		SNP: sha512.Sum512(append([]byte("IntentLock/AzureOperation/SNP/v1\x00"), binding[:]...)),
		TPM: sha256.Sum256(append([]byte("IntentLock/AzureOperation/TPM/v1\x00"), binding[:]...)),
	}
}

func readOperationEnrollment(g Guest, enrollmentDir string) (verification.Policy, error) {
	var p verification.Policy
	if !azureIdentity(g) || !absolute(enrollmentDir) {
		return p, errClosed
	}
	pin := g.AzureEnrollment
	if g.AzureContinuity != "" {
		pin = g.AzureContinuity
	}
	enrollment, err := readPrivate(filepath.Join(enrollmentDir, pin+".json"), 8192)
	if err != nil || json.Unmarshal(enrollment, &p, json.RejectUnknownMembers(true)) != nil {
		return p, errClosed
	}
	if p.Product != g.Product || p.Chip != g.Chip ||
		p.Measurement != g.Launch || p.VCEKSHA256 != g.VCEK {
		return p, errClosed
	}
	if g.AzureContinuity != "" {
		pins, err := p.Pins()
		if err != nil || pins.Enrollment != g.AzureContinuity || pins.Instance != g.Instance {
			return p, errClosed
		}
	} else if hash(enrollment) != g.AzureEnrollment || p.ReportID != g.Instance {
		return p, errClosed
	}
	return p, nil
}

func verifyOperationHardware(g Guest, raw []byte, binding [64]byte) bool {
	if !g.azureBound() {
		return verifyHardware(g, raw, binding)
	}
	return checkAzureOperationEvidence(g, raw, operationChallenges(binding)) == nil
}

func checkAzureOperationEvidence(g Guest, raw []byte, ch openhcl.Challenges) error {
	var evidence openhcl.Evidence
	if len(raw) > azureOperationLimit || json.Unmarshal(raw, &evidence, json.RejectUnknownMembers(true)) != nil {
		return errClosed
	}
	p, err := readOperationEnrollment(g, os.Getenv("IL19_AZURE_ENROLLMENTS"))
	if err != nil {
		return err
	}
	endorsements := os.Getenv("IL18_ENDORSEMENTS")
	if !absolute(endorsements) {
		return errClosed
	}
	cert, err := readPrivate(filepath.Join(endorsements, g.VCEK+".der"), 16<<10)
	if err != nil {
		return err
	}
	crl, err := readPrivate(filepath.Join(endorsements, g.Product+".crl"), 1<<20)
	if err != nil {
		return err
	}
	return verification.Verify(p, evidence.Boot, evidence.Fresh, cert, crl, evidence.Quote, evidence.Signature,
		ch.SNP[:], ch.TPM[:], time.Now())
}

func azureOperationReport(ctx context.Context, binding [64]byte) ([]byte, error) {
	device, err := os.OpenFile("/dev/tpmrm0", os.O_RDWR|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer device.Close()
	stop := context.AfterFunc(ctx, func() { _ = device.Close() })
	defer stop()
	ch := operationChallenges(binding)
	evidence, err := openhcl.Collect(ctx, transport.FromReadWriter(device), ch.SNP, ch.TPM)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(evidence)
	if err != nil || len(raw) > azureOperationLimit {
		return nil, errClosed
	}
	return raw, nil
}

func serveAzureOperations(console io.Writer, endpoint netip.AddrPort, operator netip.Addr, witness string) error {
	if unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0) != nil || unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != nil {
		return errClosed
	}
	raw, err := readPrivate("/keys/policy", 16384)
	var c Council
	if err != nil || !canonical(raw, &c) || !c.valid() || !c.hardwareValid() || !c.platformsValid() {
		return errClosed
	}
	shield, err := c.shield("/keys/shield")
	if err != nil {
		return err
	}
	g, err := shield.guest(witness)
	if err != nil || !azureIdentity(g) {
		return errClosed
	}
	root := hash(raw)
	if err := probeAzureWitness(c, witness, root); err != nil {
		return err
	}
	listener, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(endpoint))
	if err != nil {
		return err
	}
	defer listener.Close()
	fmt.Fprintln(console, "intentlock: private Azure witness operations ready")
	return serveAzureOperator(listener, operator, func(conn net.Conn) error {
		return azureOperationSession(context.Background(), conn, shield, root, witness, azureOperationReport, invokeAzureWitness)
	})
}

func probeAzureWitness(c Council, witness, root string) error {
	var d device
	defer d.close()
	if err := d.open("/state", guestMode); err != nil || d.pub != witness {
		return errClosed
	}
	if err := d.bind(c); err != nil {
		return err
	}
	// A written TPM head must identify a readable authenticated ledger record.
	if state, head, err := d.load(); err != nil || head != "" && state.Root != root {
		return errClosed
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	evidence, err := d.sign(message("azure-operation-ready", nonce))
	clear(evidence)
	return err
}

func serveAzureOperator(listener *net.TCPListener, operator netip.Addr, session func(net.Conn) error) error {
	for {
		conn, err := listener.AcceptTCP()
		if err != nil {
			return err
		}
		if conn.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap() == operator {
			_ = session(conn)
		}
		_ = conn.Close()
	}
}

func azureOperationSession(parent context.Context, conn net.Conn, shield Shield, root, witness string,
	report func(context.Context, [64]byte) ([]byte, error), invoke func(context.Context, string, []byte) ([]byte, error)) error {
	ctx, cancel := context.WithTimeout(parent, azureOperationTimeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	return serverExchange(conn, shield, root, witness, func(binding [64]byte) ([]byte, error) {
		return report(ctx, binding)
	}, func(role string, raw []byte) ([]byte, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return invoke(ctx, role, raw)
	})
}

func invokeAzureWitness(ctx context.Context, role string, payload []byte) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "/signer", "witness", "/state", guestMode, role)
	cmd.Env = []string{"GOMAXPROCS=2"}
	cmd.Stdin = bytes.NewReader(payload)
	var out bounded
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return nil, errClosed
	}
	return out.buf.Bytes(), nil
}

// Copyright 2026 Protocol-X. See LICENSE.
package provision

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/google/go-tpm/tpm2/transport"
	"intentlock/azure-evidence/enrollment"
	"intentlock/azure-evidence/openhcl"
	"intentlock/azure-evidence/verification"
)

const (
	protocol      = "intentlock-azure-provision-v2"
	SessionLimit  = 20 * time.Second
	BundleLimit   = 128 << 10
	helloLimit    = 4096
	evidenceLimit = 32 << 10
	staged        = byte(1)
	ledgerRefused = byte(2)
)

// ErrLedgerRefused means the enrolled guest reached its local ledger check
// and refused to enable operations for the approved bundle.
var ErrLedgerRefused = errors.New("guest refused the approved ledger state")

type hello struct {
	Approval  Approval
	Challenge []byte
}

type AttestOptions struct {
	Certificate           tls.Certificate
	Reviewer              ed25519.PublicKey
	Approval              Approval
	Enrollment, VCEK, CRL []byte
}

type ReleaseOptions struct {
	AttestOptions
	Receipts   *ReceiptStore
	ReadBundle func(context.Context) ([]byte, error)
}

type GuestOptions struct {
	Provisioner *x509.Certificate
	ServerName  string
	Reviewer    ed25519.PublicKey
	TPM         transport.TPM
	Stage       func(context.Context, Plan, []byte) error
	Enroll      func(context.Context, WitnessAuthorization, [32]byte) (enrollment.AzureReceipt, error)
}

func tlsConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		SessionTicketsDisabled: true, NextProtos: []string{protocol}}
}

func independentReviewer(certificate *x509.Certificate, reviewer ed25519.PublicKey) error {
	if key, ok := certificate.PublicKey.(ed25519.PublicKey); ok && key.Equal(reviewer) {
		return errors.New("reviewer signing key must be distinct from provisioner TLS key")
	}
	return nil
}

func session(parent context.Context, c *tls.Conn) (context.Context, func(), error) {
	ctx, cancel := context.WithTimeout(parent, SessionLimit)
	deadline, _ := ctx.Deadline()
	closeConn := func() { _ = c.NetConn().Close() }
	stop := context.AfterFunc(ctx, closeConn)
	done := func() { stop(); closeConn(); cancel() }
	if err := c.SetDeadline(deadline); err != nil {
		done()
		return nil, nil, err
	}
	if err := c.HandshakeContext(ctx); err != nil {
		done()
		return nil, nil, err
	}
	state := c.ConnectionState()
	if state.DidResume || state.NegotiatedProtocol != protocol {
		done()
		return nil, nil, errors.New("unexpected TLS session or ALPN")
	}
	return ctx, done, nil
}

func send(w io.Writer, raw []byte, limit int) error {
	if len(raw) == 0 || len(raw) > limit {
		return errors.New("outbound frame length is invalid")
	}
	header := binary.BigEndian.AppendUint32(nil, uint32(len(raw)))
	if n, err := w.Write(header); err != nil {
		return err
	} else if n != len(header) {
		return io.ErrShortWrite
	}
	if n, err := w.Write(raw); err != nil {
		return err
	} else if n != len(raw) {
		return io.ErrShortWrite
	}
	return nil
}

func frame(r io.Reader, limit int) ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint32(header[:])
	if length == 0 || length > uint32(limit) {
		return nil, errors.New("inbound frame length is invalid")
	}
	raw := make([]byte, int(length))
	if _, err := io.ReadFull(r, raw); err != nil {
		clear(raw)
		return nil, err
	}
	return raw, nil
}

func sendJSON(w io.Writer, value any, limit int) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return send(w, raw, limit)
}

func receiveJSON(r io.Reader, value any, limit int) error {
	raw, err := frame(r, limit)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, value, json.RejectUnknownMembers(true))
}

// Release provisions an independently enrolled witness on one private connection.
// It consumes the signed approval before attempting to transmit protected bytes.
func Release(ctx context.Context, conn net.Conn, options ReleaseOptions) error {
	p, err := options.policy()
	if err != nil {
		conn.Close()
		return err
	}
	if options.Approval.Plan.Continuity != nil {
		pins, err := p.Pins()
		if err != nil || pins != *options.Approval.Plan.Continuity {
			conn.Close()
			return errors.New("exact Azure enrollment does not match the signed continuity pins")
		}
	}
	return release(ctx, conn, options, options.verifier(p))
}

func release(parent context.Context, conn net.Conn, options ReleaseOptions,
	verify func(openhcl.Evidence, openhcl.Challenges) error) error {
	if options.Approval.Plan.attestationOnly() || options.Approval.Plan.EnrollWitness || options.ReadBundle == nil || options.Receipts == nil {
		conn.Close()
		return errors.New("release requires a credential approval, credential source and receipt store")
	}
	return attestGuest(parent, conn, options.AttestOptions, verify, func(ctx context.Context, c *tls.Conn, approval Approval, id [32]byte) error {
		return transmitBundle(ctx, c, approval, id, options)
	})
}

func (o AttestOptions) policy() (verification.Policy, error) {
	var p verification.Policy
	if len(o.Enrollment) > 8192 || len(o.VCEK) > 16<<10 || len(o.CRL) > 1<<20 {
		return p, errors.New("enrollment or endorsements exceed attestation limits")
	}
	err := json.Unmarshal(o.Enrollment, &p, json.RejectUnknownMembers(true))
	return p, err
}

func (o AttestOptions) verifier(p verification.Policy) func(openhcl.Evidence, openhcl.Challenges) error {
	return func(e openhcl.Evidence, c openhcl.Challenges) error {
		return verification.Verify(p, e.Boot, e.Fresh, o.VCEK, o.CRL,
			e.Quote, e.Signature, c.SNP[:], c.TPM[:], time.Now())
	}
}

func attestGuest(parent context.Context, conn net.Conn, options AttestOptions,
	verify func(openhcl.Evidence, openhcl.Challenges) error,
	finish func(context.Context, *tls.Conn, Approval, [32]byte) error) error {
	defer conn.Close()
	if len(options.Certificate.Certificate) == 0 {
		return errors.New("missing attestation TLS identity")
	}
	certificate, err := x509.ParseCertificate(options.Certificate.Certificate[0])
	if err != nil {
		return err
	}
	if err := independentReviewer(certificate, options.Reviewer); err != nil {
		return err
	}
	approval := options.Approval
	releaseID, err := authorize(approval, options.Reviewer, time.Now())
	if err != nil {
		return err
	}
	enrollment, _ := digest(approval.Plan.EnrollmentSHA256)
	if sha256.Sum256(options.Enrollment) != enrollment {
		return errors.New("enrollment does not match the signed plan")
	}
	manifest, _ := digest(approval.Plan.ManifestSHA256)
	cfg := tlsConfig()
	cfg.Certificates = []tls.Certificate{options.Certificate}
	c := tls.Server(conn, cfg)
	ctx, done, err := session(parent, c)
	if err != nil {
		return err
	}
	defer done()
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	challenges, err := openhcl.SessionChallenges(c.ConnectionState(), manifest, nonce)
	if err != nil {
		return err
	}
	if err := sendJSON(c, hello{Approval: approval, Challenge: nonce[:]}, helloLimit); err != nil {
		return err
	}
	var evidence openhcl.Evidence
	if err := receiveJSON(c, &evidence, evidenceLimit); err != nil {
		return err
	}
	if err := verify(evidence, challenges); err != nil {
		return fmt.Errorf("Azure attestation refused: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := authorize(approval, options.Reviewer, time.Now()); err != nil {
		return err
	}
	return finish(ctx, c, approval, releaseID)
}

func transmitBundle(ctx context.Context, c *tls.Conn, approval Approval, releaseID [32]byte, options ReleaseOptions) error {
	payload, err := options.ReadBundle(ctx)
	defer clear(payload)
	if err != nil {
		return err
	}
	expected, _ := digest(approval.Plan.BundleSHA256)
	if len(payload) == 0 || len(payload) > BundleLimit || sha256.Sum256(payload) != expected {
		return errors.New("credential bundle does not match the signed plan")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := authorize(approval, options.Reviewer, time.Now()); err != nil {
		return err
	}
	if err := options.Receipts.consume(releaseID); err != nil {
		return err
	}
	if err := send(c, payload, BundleLimit); err != nil {
		return err
	}
	reply, err := frame(c, 1)
	if err != nil {
		return err
	}
	switch reply[0] {
	case staged:
		return nil
	case ledgerRefused:
		return ErrLedgerRefused
	default:
		return errors.New("guest did not confirm staging")
	}
}

// Receive authenticates the provisioner and stages one approved bundle.
// Stage must finish all local validation and durable staging before returning nil.
func Receive(ctx context.Context, conn net.Conn, options GuestOptions) error {
	if options.TPM == nil {
		conn.Close()
		return errors.New("missing guest TPM transport")
	}
	return receive(ctx, conn, options, func(ctx context.Context, c openhcl.Challenges) (openhcl.Evidence, error) {
		return openhcl.Collect(ctx, options.TPM, c.SNP, c.TPM)
	})
}

func receive(parent context.Context, conn net.Conn, options GuestOptions,
	collect func(context.Context, openhcl.Challenges) (openhcl.Evidence, error)) error {
	defer conn.Close()
	if options.Provisioner == nil || options.ServerName == "" || options.Stage == nil {
		return errors.New("missing pinned provisioner identity or credential staging callback")
	}
	if err := independentReviewer(options.Provisioner, options.Reviewer); err != nil {
		return err
	}
	roots := x509.NewCertPool()
	roots.AddCert(options.Provisioner)
	pin := sha256.Sum256(options.Provisioner.Raw)
	cfg := tlsConfig()
	cfg.RootCAs = roots
	cfg.ServerName = options.ServerName
	cfg.VerifyConnection = func(s tls.ConnectionState) error {
		if len(s.PeerCertificates) == 0 || sha256.Sum256(s.PeerCertificates[0].Raw) != pin {
			return errors.New("provisioner TLS certificate does not match the enrolled pin")
		}
		return nil
	}
	c := tls.Client(conn, cfg)
	ctx, done, err := session(parent, c)
	if err != nil {
		return err
	}
	defer done()
	var request hello
	if err := receiveJSON(c, &request, helloLimit); err != nil {
		return err
	}
	if _, err := authorize(request.Approval, options.Reviewer, time.Now()); err != nil {
		return err
	}
	if len(request.Challenge) != 32 {
		return errors.New("invalid relying-party nonce")
	}
	manifest, _ := digest(request.Approval.Plan.ManifestSHA256)
	challenges, err := openhcl.SessionChallenges(c.ConnectionState(), manifest, [32]byte(request.Challenge))
	if err != nil {
		return err
	}
	evidence, err := collect(ctx, challenges)
	if err != nil {
		return err
	}
	if err := sendJSON(c, evidence, evidenceLimit); err != nil {
		return err
	}
	if request.Approval.Plan.BundleSHA256 == AuditBundleDigest() {
		return ErrAuditOnly
	}
	if request.Approval.Plan.BundleSHA256 == InventoryBundleDigest() {
		return ErrInventoryOnly
	}
	if request.Approval.Plan.EnrollWitness {
		return receiveWitnessEnrollment(ctx, c, request.Approval, options, challenges)
	}
	payload, err := frame(c, BundleLimit)
	if err != nil {
		return err
	}
	defer clear(payload)
	if _, err := authorize(request.Approval, options.Reviewer, time.Now()); err != nil {
		return err
	}
	expected, _ := digest(request.Approval.Plan.BundleSHA256)
	if sha256.Sum256(payload) != expected {
		return errors.New("received bundle does not match the signed plan")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := options.Stage(ctx, request.Approval.Plan, payload); err != nil {
		if errors.Is(err, ErrLedgerRefused) {
			return errors.Join(err, send(c, []byte{ledgerRefused}, 1))
		}
		return err
	}
	return send(c, []byte{staged}, 1)
}

// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/aws/smithy-go"
)

const (
	planSchema      = "intentlock.handoff.failover.v1"
	maxPlanSize     = 16 << 10
	providerTimeout = 8 * time.Second
)

var (
	errPlan                = errors.New("invalid, expired or independently unapproved handoff plan")
	errProviderUnavailable = errors.New("handoff provider unavailable")
	errNoReplica           = errors.New("all approved handoff providers unavailable")
	errReplicaMissing      = fmt.Errorf("%w: pinned replica missing", errHandoff)
)

type replica struct {
	Provider string `json:"provider"`
	Location string `json:"location"`
	Bucket   string `json:"bucket"`
	Owner    string `json:"owner,omitempty"`
	Version  string `json:"version"`
}

type handoffPlan struct {
	Schema        string    `json:"schema"`
	SHA256        string    `json:"sha256"`
	RetainThrough string    `json:"retain_through"`
	ExpiresAt     string    `json:"expires_at"`
	Replicas      []replica `json:"replicas"`
}

type approval struct {
	key       ed25519.PublicKey
	signature []byte
}

type approvedPlan struct {
	digest, planSHA          string
	retainThrough, expiresAt time.Time
	replicas                 []replica
	publisher, verifier      ed25519.PublicKey
}

func parseUTC(value string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339, value)
	if err != nil || t.UTC().Format(time.RFC3339) != value {
		return time.Time{}, errPlan
	}
	return t, nil
}

func readPlanFile(path string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, errPlan
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errPlan
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return nil, errPlan
	}
	return raw, nil
}

func readApproval(keyPath, signaturePath string) (approval, error) {
	raw, err := readPlanFile(keyPath, 1024)
	if err != nil {
		return approval{}, err
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return approval{}, errPlan
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return approval{}, errPlan
	}
	key, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return approval{}, errPlan
	}
	sig, err := readSignature(signaturePath)
	if err != nil {
		return approval{}, err
	}
	return approval{key, sig}, nil
}

func readSignature(path string) ([]byte, error) {
	sig, err := readPlanFile(path, ed25519.SignatureSize)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, errPlan
	}
	return sig, nil
}

func verifyPlan(raw []byte, publisher, verifier approval, digest string, deadline, now time.Time) (approvedPlan, error) {
	var p handoffPlan
	if len(publisher.key) != ed25519.PublicKeySize || len(verifier.key) != ed25519.PublicKeySize ||
		bytes.Equal(publisher.key, verifier.key) || !ed25519.Verify(publisher.key, raw, publisher.signature) ||
		!ed25519.Verify(verifier.key, raw, verifier.signature) || json.Unmarshal(raw, &p) != nil {
		return approvedPlan{}, errPlan
	}
	compact := new(bytes.Buffer)
	canonical, err := json.Marshal(p)
	if err != nil || json.Compact(compact, raw) != nil || !bytes.Equal(compact.Bytes(), canonical) {
		return approvedPlan{}, errPlan
	}
	retain, err := parseUTC(p.RetainThrough)
	expires, expiryErr := parseUTC(p.ExpiresAt)
	if p.Schema != planSchema || !digestID.MatchString(digest) || p.SHA256 != digest ||
		err != nil || expiryErr != nil || !deadline.After(now) || retain.Before(deadline) ||
		!expires.After(now) || expires.After(retain) || expires.After(now.Add(24*time.Hour)) ||
		len(p.Replicas) != 3 {
		return approvedPlan{}, errPlan
	}
	seen := make(map[string]bool, 3)
	for _, r := range p.Replicas {
		h := handoff{bucket: r.Bucket, owner: r.Owner, version: r.Version, id: digest, retainThrough: retain}
		if seen[r.Provider] || !h.valid(now) || !r.valid() {
			return approvedPlan{}, errPlan
		}
		seen[r.Provider] = true
	}
	return approvedPlan{digest: digest, planSHA: fmt.Sprintf("%x", sha256.Sum256(raw)),
		retainThrough: retain, expiresAt: expires, replicas: p.Replicas,
		publisher: publisher.key, verifier: verifier.key}, nil
}

func (r replica) valid() bool {
	switch r.Provider {
	case "s3":
		return regionName.MatchString(r.Location) && ownerID.MatchString(r.Owner)
	case "azure":
		return azureAccount.MatchString(r.Location) && r.Owner == "" &&
			!strings.Contains(r.Bucket, "--") && validAzureVersion(r.Version)
	case "b2":
		return b2Region.MatchString(r.Location) && r.Owner == ""
	default:
		return false
	}
}

func outageStatus(status int) bool {
	switch status {
	case http.StatusRequestTimeout, http.StatusTooManyRequests, http.StatusInternalServerError,
		http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

func providerError(err error) error {
	var status interface{ HTTPStatusCode() int }
	if errors.As(err, &status) {
		if outageStatus(status.HTTPStatusCode()) {
			return errProviderUnavailable
		}
		return errHandoff
	}
	var netErr net.Error
	var dnsErr *net.DNSError
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) ||
		(errors.As(err, &dnsErr) && dnsErr.IsTemporary) ||
		errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) {
		return errProviderUnavailable
	}
	return errHandoff
}

// Only a version-specific object read may classify a provider response as a
// confirmed absence. A missing bucket, bare 404, or retention error is ambiguous.
func objectReadError(err error) error {
	var status interface{ HTTPStatusCode() int }
	var api smithy.APIError
	if errors.As(err, &status) && status.HTTPStatusCode() == http.StatusNotFound && errors.As(err, &api) {
		switch api.ErrorCode() {
		case "NoSuchKey", "NoSuchVersion":
			return errReplicaMissing
		}
	}
	return providerError(err)
}

func selectReplica(ctx context.Context, client *http.Client, plan approvedPlan, timeout time.Duration, audit io.Writer) ([]byte, error) {
	ctx, stop := context.WithDeadline(ctx, plan.expiresAt)
	defer stop()
	for _, r := range plan.replicas {
		if ctx.Err() != nil {
			return nil, errPlan
		}
		attempt, cancel := context.WithTimeout(ctx, timeout)
		data, err := fetchPinned(attempt, client, r.Provider, r.Location, plan.handoff(r))
		attemptErr := attempt.Err()
		cancel()
		if ctx.Err() != nil {
			return nil, errPlan
		}
		switch {
		case errors.Is(err, errProviderUnavailable) || (err == nil && errors.Is(attemptErr, context.DeadlineExceeded)):
			fmt.Fprintf(audit, "handoff %s unavailable\n", r.Provider)
		case errors.Is(err, errReplicaMissing):
			fmt.Fprintf(audit, "handoff %s missing\n", r.Provider)
		case err != nil:
			return nil, fmt.Errorf("handoff %s: %w", r.Provider, err)
		default:
			fmt.Fprintf(audit, "handoff %s verified\n", r.Provider)
			return data, nil
		}
	}
	return nil, errNoReplica
}

func runFailover(args []string) error {
	client := handoffHTTP()
	defer client.CloseIdleConnections()
	return runFailoverWith(context.Background(), client, args, providerTimeout, os.Stdout, os.Stderr)
}

func runFailoverWith(ctx context.Context, client *http.Client, args []string, timeout time.Duration, out, audit io.Writer) error {
	if len(args) != 7 {
		return errors.New("usage: intentlock-handoff failover EXPECTED_SHA256 RETAIN_THROUGH_UTC PLAN PUBLISHER_PUB VERIFIER_PUB PUBLISHER_SIG VERIFIER_SIG")
	}
	plan, err := loadPlan(args)
	if err != nil {
		return err
	}
	return releasePlan(ctx, client, plan, timeout, out, audit)
}

func loadPlan(args []string) (approvedPlan, error) {
	deadline, err := parseUTC(args[1])
	if err != nil {
		return approvedPlan{}, err
	}
	raw, err := readPlanFile(args[2], maxPlanSize)
	if err != nil {
		return approvedPlan{}, err
	}
	publisher, err := readApproval(args[3], args[5])
	if err != nil {
		return approvedPlan{}, err
	}
	verifier, err := readApproval(args[4], args[6])
	if err != nil {
		return approvedPlan{}, err
	}
	return verifyPlan(raw, publisher, verifier, args[0], deadline, time.Now())
}

func (plan approvedPlan) handoff(r replica) handoff {
	return handoff{bucket: r.Bucket, owner: r.Owner, version: r.Version, id: plan.digest, retainThrough: plan.retainThrough}
}

func releasePlan(ctx context.Context, client *http.Client, plan approvedPlan, timeout time.Duration, out, audit io.Writer) error {
	data, err := selectReplica(ctx, client, plan, timeout, audit)
	if err != nil {
		return err
	}
	if ctx.Err() != nil || !plan.expiresAt.After(time.Now()) {
		return errPlan
	}
	n, err := out.Write(data)
	if err == nil && n != len(data) {
		return io.ErrShortWrite
	}
	return err
}

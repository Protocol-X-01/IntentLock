// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"time"

	"golang.org/x/sys/unix"

	"intentlock/azure-evidence/provision"
	"intentlock/azure-evidence/verification"
)

func readRegular(path string, limit int64, private bool) ([]byte, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	var info unix.Stat_t
	if err := unix.Fstat(fd, &info); err != nil {
		return nil, err
	}
	if info.Mode&unix.S_IFMT != unix.S_IFREG ||
		(private && (info.Mode&0077 != 0 || info.Uid != uint32(os.Geteuid()))) {
		return nil, errors.New("expected a regular file with required ownership and permissions")
	}
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(raw) == 0 || int64(len(raw)) > limit {
		clear(raw)
		return nil, errors.New("file unreadable, empty or exceeds size limit")
	}
	return raw, nil
}

func approve(args []string, command string) error {
	inventory := command == "approve-inventory"
	release := command == "approve"
	witnessEnrollment := command == "approve-witness"
	f := flag.NewFlagSet(command, flag.ContinueOnError)
	manifest := f.String("manifest-sha256", "", "approved image manifest digest")
	var witness, auditBaseline string
	if release {
		f.StringVar(&witness, "witness", "", "independently enrolled compressed P-256 witness public key in hex")
	}
	if command == "approve-audit" {
		f.StringVar(&auditBaseline, "baseline-pcr11", "", "independently measured PCR 11 for the approved release image")
	}
	enrollment := f.String("enrollment", "", "reviewed enrollment JSON file")
	var bundle, ledgerHead string
	var continuity bool
	if release {
		f.StringVar(&bundle, "bundle", "", "private credential bundle file")
		f.StringVar(&ledgerHead, "ledger-head", "", "independently retained TPM head, or 'empty' for an authorized new ledger")
		f.BoolVar(&continuity, "continuity", false, "bind the witness policy to the stable Azure enrollment across boot identities")
	}
	if witnessEnrollment {
		f.StringVar(&bundle, "authorization", "", "private TPM enrollment authorization JSON")
	}
	seedFile := f.String("reviewer-seed", "", "private 32-byte reviewer signing seed")
	lifetime := f.Duration("ttl", 10*time.Minute, "approval lifetime")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || *lifetime < time.Second || *lifetime > 24*time.Hour {
		return errors.New("expected named options and an approval lifetime from one second to 24 hours")
	}
	approved, err := readRegular(*enrollment, 8192, false)
	if err != nil {
		return err
	}
	bundleDigest := provision.AuditBundleDigest()
	var witnessPCRComposite string
	if inventory {
		bundleDigest = provision.InventoryBundleDigest()
		if _, err := provision.ParseInventoryPolicy(approved); err != nil {
			return err
		}
	}
	if release || witnessEnrollment {
		limit := int64(provision.BundleLimit)
		if witnessEnrollment {
			limit = provision.WitnessAuthorizationLimit
		}
		secret, err := readRegular(bundle, limit, true)
		if err != nil {
			return err
		}
		defer clear(secret)
		if witnessEnrollment {
			var envelope provision.WitnessAuthorization
			defer func() {
				clear(envelope.Auth)
				clear(envelope.AKAuth)
			}()
			if err := json.Unmarshal(secret, &envelope, json.RejectUnknownMembers(true)); err != nil {
				return errors.New("invalid witness authorization JSON")
			}
			if _, _, err := envelope.Decode(); err != nil {
				return err
			}
			witnessPCRComposite = envelope.PCRComposite
		}
		bundleDigest = fmt.Sprintf("%x", sha256.Sum256(secret))
	}
	seed, err := readRegular(*seedFile, ed25519.SeedSize, true)
	if err != nil {
		return err
	}
	defer clear(seed)
	if len(seed) != ed25519.SeedSize {
		return errors.New("invalid reviewer seed length")
	}
	key := ed25519.NewKeyFromSeed(seed)
	defer clear(key)
	now := time.Now()
	var pins *verification.ContinuityPins
	if continuity {
		pins, err = enrollmentPins(approved)
		if err != nil {
			return err
		}
	}
	plan, err := provision.Sign(provision.Plan{
		ManifestSHA256: *manifest, EnrollmentSHA256: fmt.Sprintf("%x", sha256.Sum256(approved)),
		BundleSHA256: bundleDigest, Witness: witness, Expires: now.Add(*lifetime).Unix(),
		EnrollWitness: witnessEnrollment,
		LedgerHead:    ledgerHead, AuditBaselinePCR11: auditBaseline, WitnessPCRComposite: witnessPCRComposite,
		Continuity: pins,
	}, key, now)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(plan)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(os.Stdout, string(raw))
	return err
}

func enrollmentPins(raw []byte) (*verification.ContinuityPins, error) {
	var policy verification.Policy
	if err := json.Unmarshal(raw, &policy, json.RejectUnknownMembers(true)); err != nil {
		return nil, err
	}
	pins, err := policy.Pins()
	return &pins, err
}

func serve(args []string) error {
	return serveAttestation(args, "serve")
}

func serveAttestation(args []string, command string) error {
	audit, inventory := command == "audit-boot", command == "inventory"
	witnessEnrollment := command == "enroll-witness"
	f := flag.NewFlagSet(command, flag.ContinueOnError)
	address := f.String("listen", "", "private IPv4 address and TCP port")
	enrollment := f.String("enrollment", "", "reviewed enrollment JSON file")
	approval := f.String("approval", "", "signed release approval file")
	reviewer := f.String("reviewer", "", "raw 32-byte reviewer public key")
	certificate := f.String("tls-cert", "", "provisioner TLS certificate PEM")
	key := f.String("tls-key", "", "private provisioner TLS key PEM")
	var vcek, crl, bundle, receiptDir, output string
	if !inventory {
		f.StringVar(&vcek, "vcek", "", "enrolled AMD VCEK certificate file")
		f.StringVar(&crl, "crl", "", "AMD CRL in DER format")
	}
	switch {
	case inventory:
		f.StringVar(&output, "output", "", "new owner-only inventory capture file")
	case witnessEnrollment:
		f.StringVar(&bundle, "authorization", "", "private TPM enrollment authorization JSON")
		f.StringVar(&receiptDir, "receipts", "", "absolute private persistent receipt directory")
	case !audit:
		f.StringVar(&bundle, "bundle", "", "private credential bundle file")
		f.StringVar(&receiptDir, "receipts", "", "absolute private persistent receipt directory")
	}
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return errors.New("expected named options")
	}
	if inventory && output == "" {
		return errors.New("inventory requires --output")
	}
	entry, err := netip.ParseAddrPort(*address)
	if err != nil || entry.Port() == 0 || !entry.Addr().Is4() ||
		!(entry.Addr().IsPrivate() || entry.Addr().IsLoopback()) {
		return errors.New("listen requires an explicit private or loopback IPv4 address and port")
	}
	limits := []int64{8192, 4096, 32, 64 << 10, 64 << 10}
	files := []string{*enrollment, *approval, *reviewer, *certificate, *key}
	raw := make([][]byte, len(files))
	for i, path := range files {
		data, err := readRegular(path, limits[i], i == 4)
		if err != nil {
			return err
		}
		raw[i] = data
		if i == 4 {
			defer clear(data)
		}
	}
	var a provision.Approval
	if err := json.Unmarshal(raw[1], &a, json.RejectUnknownMembers(true)); err != nil {
		return err
	}
	if (a.Plan.BundleSHA256 == provision.AuditBundleDigest()) != audit ||
		(a.Plan.BundleSHA256 == provision.InventoryBundleDigest()) != inventory || a.Plan.EnrollWitness != witnessEnrollment {
		return errors.New("approval type does not match the requested mode")
	}
	if len(raw[2]) != ed25519.PublicKeySize {
		return errors.New("invalid reviewer public key length")
	}
	cert, err := tls.X509KeyPair(raw[3], raw[4])
	if err != nil {
		return err
	}
	attest := provision.AttestOptions{Certificate: cert, Reviewer: ed25519.PublicKey(raw[2]), Approval: a, Enrollment: raw[0]}
	if inventory {
		if _, err := provision.ParseInventoryPolicy(attest.Enrollment); err != nil {
			return err
		}
	} else {
		attest.VCEK, err = readRegular(vcek, 16<<10, false)
		if err != nil {
			return err
		}
		attest.CRL, err = readRegular(crl, 1<<20, false)
		if err != nil {
			return err
		}
	}
	var store *provision.ReceiptStore
	if !audit && !inventory {
		store, err = provision.OpenReceiptStore(receiptDir)
		if err != nil {
			return err
		}
		defer store.Close()
	}
	listener, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(entry))
	if err != nil {
		return err
	}
	defer listener.Close()
	if err := listener.SetDeadline(time.Now().Add(2 * time.Minute)); err != nil {
		return err
	}
	conn, err := listener.AcceptTCP()
	if err != nil {
		return err
	}
	if inventory {
		capture, err := provision.CaptureInventory(context.Background(), conn, attest)
		if err != nil {
			return err
		}
		return saveInventory(output, capture)
	}
	if audit {
		result, err := provision.AuditBoot(context.Background(), conn, attest)
		if err != nil {
			return err
		}
		out, err := json.Marshal(result)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(os.Stdout, string(out))
		return err
	}
	if witnessEnrollment {
		result, err := provision.EnrollWitness(context.Background(), conn, provision.WitnessOptions{
			AttestOptions: attest, Receipts: store,
			ReadAuthorization: func(ctx context.Context) ([]byte, error) {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				return readRegular(bundle, provision.WitnessAuthorizationLimit, true)
			},
		})
		if err != nil {
			return err
		}
		out, err := json.Marshal(result)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(os.Stdout, string(out))
		return err
	}
	return provision.Release(context.Background(), conn, provision.ReleaseOptions{
		AttestOptions: attest,
		Receipts:      store, ReadBundle: func(ctx context.Context) ([]byte, error) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			return readRegular(bundle, provision.BundleLimit, true)
		},
	})
}

func run(args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "approve", "approve-audit", "approve-inventory", "approve-witness":
			return approve(args[1:], args[0])
		case "serve":
			return serve(args[1:])
		case "audit-boot", "inventory", "enroll-witness":
			return serveAttestation(args[1:], args[0])
		case "verify-inventory":
			return verifyInventory(args[1:])
		case "continuity-pins":
			if len(args) != 2 {
				return errors.New("usage: azure-release continuity-pins reviewed-enrollment.json")
			}
			raw, err := readRegular(args[1], 8192, false)
			if err != nil {
				return err
			}
			pins, err := enrollmentPins(raw)
			if err != nil {
				return err
			}
			result, err := json.Marshal(pins)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(os.Stdout, string(result))
			return err
		}
	}
	return errors.New("usage: azure-release approve|approve-audit|approve-inventory|approve-witness|serve|audit-boot|inventory|verify-inventory|enroll-witness|continuity-pins [options]")
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		if errors.Is(err, provision.ErrLedgerRefused) {
			fmt.Println("Attested guest refused the approved ledger state")
			os.Exit(43)
		}
		fmt.Fprintln(os.Stderr, "Azure release refused:", err)
		os.Exit(1)
	}
	if len(os.Args) > 1 && os.Args[1] == "serve" {
		fmt.Println("Guest confirmed approved bundle staging")
	}
}

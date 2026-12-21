// Copyright 2026 Protocol-X. See LICENSE.
package provision

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json/v2"
	"errors"
	"net"
	"time"

	"intentlock/azure-evidence/enrollment"
	"intentlock/azure-evidence/openhcl"
)

const WitnessAuthorizationLimit = 4096
const witnessReceiptLimit = 4096

var ErrWitnessEnrolled = errors.New("witness TPM enrollment submitted without credential staging")

type WitnessAuthorization struct {
	PCRComposite string
	Auth         []byte
	AKAuth       []byte
}

type witnessPCRQuote struct {
	Quote, Signature []byte
}

func (w WitnessAuthorization) Decode() ([32]byte, enrollment.Credentials, error) {
	pcr, err := digest(w.PCRComposite)
	if err != nil || len(w.Auth) != 64 || len(w.AKAuth) != 32 {
		return [32]byte{}, enrollment.Credentials{}, errors.New("invalid witness authorization envelope")
	}
	c := enrollment.Credentials{
		Witness: [32]byte(w.Auth[:32]), Ledger: [32]byte(w.Auth[32:]), AK: [32]byte(w.AKAuth),
	}
	if c.Witness == ([32]byte{}) || c.Ledger == ([32]byte{}) || c.AK == ([32]byte{}) ||
		c.Witness == c.Ledger || c.Witness == c.AK || c.Ledger == c.AK {
		return [32]byte{}, enrollment.Credentials{}, errors.New("witness authorizations must be distinct and nonzero")
	}
	return pcr, c, nil
}

func parseWitnessAuthorization(raw []byte) (WitnessAuthorization, error) {
	var w WitnessAuthorization
	if len(raw) == 0 || len(raw) > WitnessAuthorizationLimit {
		return w, errors.New("invalid witness authorization length")
	}
	if err := json.Unmarshal(raw, &w, json.RejectUnknownMembers(true)); err != nil {
		w.clear()
		return WitnessAuthorization{}, errors.New("invalid witness authorization JSON")
	}
	if _, _, err := w.Decode(); err != nil {
		w.clear()
		return WitnessAuthorization{}, err
	}
	return w, nil
}

func (w WitnessAuthorization) clear() {
	clear(w.Auth)
	clear(w.AKAuth)
}

type WitnessOptions struct {
	AttestOptions
	Receipts          *ReceiptStore
	ReadAuthorization func(context.Context) ([]byte, error)
}

func witnessNonce(ch openhcl.Challenges) [32]byte {
	v := sha256.New()
	_, _ = v.Write([]byte("IntentLock/AzureWitnessEnrollment/TLS/v1\x00"))
	_, _ = v.Write(ch.SNP[:])
	_, _ = v.Write(ch.TPM[:])
	return [32]byte(v.Sum(nil))
}

func witnessPCRChallenge(nonce [32]byte) [32]byte {
	return sha256.Sum256(append([]byte("IntentLock/AzureWitnessEnrollment/PCRPreflight/v1\x00"), nonce[:]...))
}

// EnrollWitness sends only TPM authorizations to the attested guest. It returns
// a witness identity only after the platform-certified enrollment proof verifies.
func EnrollWitness(ctx context.Context, conn net.Conn, options WitnessOptions) (enrollment.AzureIdentity, error) {
	p, err := options.policy()
	if err != nil {
		conn.Close()
		return enrollment.AzureIdentity{}, err
	}
	return enrollWitness(ctx, conn, options, options.verifier(p))
}

func enrollWitness(ctx context.Context, conn net.Conn, options WitnessOptions,
	verify func(openhcl.Evidence, openhcl.Challenges) error) (enrollment.AzureIdentity, error) {
	defer conn.Close()
	if !options.Approval.Plan.EnrollWitness || options.Receipts == nil || options.ReadAuthorization == nil {
		return enrollment.AzureIdentity{}, errors.New("witness enrollment requires its own approval, authorization source and receipt store")
	}
	var nonce [32]byte
	var platform *rsa.PublicKey
	var identity enrollment.AzureIdentity
	err := attestGuest(ctx, conn, options.AttestOptions, func(e openhcl.Evidence, ch openhcl.Challenges) error {
		if err := verify(e, ch); err != nil {
			return err
		}
		_, claims, err := openhcl.Parse(e.Boot)
		if err != nil {
			return err
		}
		platform, err = claims.AttestationKey()
		nonce = witnessNonce(ch)
		return err
	}, func(ctx context.Context, c *tls.Conn, a Approval, id [32]byte) error {
		var quote witnessPCRQuote
		if err := receiveJSON(c, &quote, witnessReceiptLimit); err != nil {
			return err
		}
		pcr, _ := digest(a.Plan.WitnessPCRComposite)
		if err := enrollment.VerifyAzureEnrollmentPCRs(quote.Quote, quote.Signature, pcr, witnessPCRChallenge(nonce), platform); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		raw, err := options.ReadAuthorization(ctx)
		defer clear(raw)
		if err != nil {
			return err
		}
		expected, _ := digest(a.Plan.BundleSHA256)
		if sha256.Sum256(raw) != expected {
			return errors.New("witness authorization does not match the signed plan")
		}
		payload, err := parseWitnessAuthorization(raw)
		if err != nil {
			return err
		}
		defer payload.clear()
		if payload.PCRComposite != a.Plan.WitnessPCRComposite {
			return errors.New("witness authorization PCR composite differs from the signed plan")
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err := authorize(a, options.Reviewer, time.Now()); err != nil {
			return err
		}
		if err := options.Receipts.consume(id); err != nil {
			return err
		}
		if err := send(c, raw, WitnessAuthorizationLimit); err != nil {
			return err
		}
		var receipt enrollment.AzureReceipt
		if err := receiveJSON(c, &receipt, witnessReceiptLimit); err != nil {
			return err
		}
		identity, err = enrollment.VerifyAzure(receipt, pcr, nonce, platform)
		return err
	})
	if err != nil {
		return enrollment.AzureIdentity{}, err
	}
	return identity, nil
}

func receiveWitnessEnrollment(ctx context.Context, c *tls.Conn, a Approval, options GuestOptions, ch openhcl.Challenges) error {
	if options.Enroll == nil || options.TPM == nil {
		return errors.New("guest witness enrollment is unavailable")
	}
	nonce := witnessNonce(ch)
	quote, signature, err := openhcl.QuoteWitnessPCRs(options.TPM, witnessPCRChallenge(nonce))
	if err != nil {
		return err
	}
	if err := sendJSON(c, witnessPCRQuote{Quote: quote, Signature: signature}, witnessReceiptLimit); err != nil {
		return err
	}
	raw, err := frame(c, WitnessAuthorizationLimit)
	if err != nil {
		return err
	}
	defer clear(raw)
	expected, _ := digest(a.Plan.BundleSHA256)
	if sha256.Sum256(raw) != expected {
		return errors.New("received witness authorization does not match the signed plan")
	}
	if _, err := authorize(a, options.Reviewer, time.Now()); err != nil {
		return err
	}
	payload, err := parseWitnessAuthorization(raw)
	if err != nil {
		return err
	}
	defer payload.clear()
	if payload.PCRComposite != a.Plan.WitnessPCRComposite {
		return errors.New("witness authorization PCR composite differs from the signed plan")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	r, err := options.Enroll(ctx, payload, nonce)
	if err != nil {
		return err
	}
	if err := sendJSON(c, r, witnessReceiptLimit); err != nil {
		return err
	}
	return ErrWitnessEnrolled
}

// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	obj "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
)

var (
	azureName    = regexp.MustCompile(`^[a-z0-9]{3,24}$`)
	b2Region     = regexp.MustCompile(`^[a-z]{2}-[a-z0-9]{2,16}-[0-9]{3}$`)
	azureFailure = errors.New("Azure version, content or locked retention unavailable")
	b2Failure    = errors.New("B2 version, content or compliance retention unavailable")
)

func vaultHTTP() *http.Client {
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, DisableCompression: true, MaxResponseHeaderBytes: 64 << 10, ResponseHeaderTimeout: 10 * time.Second, IdleConnTimeout: 30 * time.Second}
	return &http.Client{Transport: tr, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

type azureBlob struct {
	client        *http.Client
	prefix, token string
}

func (a azureBlob) request(ctx context.Context, method string, c checkpoint, body []byte, until time.Time) (*http.Response, error) {
	address := a.prefix + c.Digest + ".record"
	if c.Version != "" {
		address += "?versionid=" + url.QueryEscape(c.Version)
	}
	req, e := http.NewRequestWithContext(ctx, method, address, bytes.NewReader(body))
	if e != nil {
		return nil, azureFailure
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	req.Header.Set("x-ms-version", "2023-11-03")
	req.Header.Set("x-ms-date", time.Now().UTC().Format(http.TimeFormat))
	if method == http.MethodPut {
		req.Header.Set("If-None-Match", "*")
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("x-ms-blob-type", "BlockBlob")
		req.Header.Set("x-ms-immutability-policy-mode", "locked")
		req.Header.Set("x-ms-immutability-policy-until-date", until.UTC().Format(http.TimeFormat))
	}
	resp, e := a.client.Do(req)
	if e != nil {
		return nil, azureFailure
	}
	return resp, nil
}
func one(h http.Header, name string) string {
	values := h.Values(name)
	if len(values) != 1 {
		return ""
	}
	return values[0]
}
func azureVersion(id string) bool {
	_, e := time.Parse(time.RFC3339Nano, id)
	return e == nil && strings.HasSuffix(id, "Z") && len(id) <= 40
}
func (a azureBlob) stage(ctx context.Context, c checkpoint, b []byte, until time.Time) (string, error) {
	resp, e := a.request(ctx, http.MethodPut, c, b, until)
	if e != nil {
		return "", e
	}
	resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusCreated:
		id := one(resp.Header, "x-ms-version-id")
		if azureVersion(id) {
			return id, nil
		}
	case http.StatusConflict, http.StatusPreconditionFailed:
		// A failed conditional create is not proof of a matching version.
		data, retention, id, err := a.get(ctx, c)
		if err == nil && bytes.Equal(data, b) && !retention.Before(until) {
			return id, nil
		}
	}
	return "", azureFailure
}
func (a azureBlob) get(ctx context.Context, c checkpoint) ([]byte, time.Time, string, error) {
	resp, e := a.request(ctx, http.MethodGet, c, nil, time.Time{})
	if e != nil {
		return nil, time.Time{}, "", e
	}
	defer resp.Body.Close()
	id := one(resp.Header, "x-ms-version-id")
	until, err := http.ParseTime(one(resp.Header, "x-ms-immutability-policy-until-date"))
	if resp.StatusCode != 200 || !azureVersion(id) || c.Version != "" && id != c.Version || err != nil ||
		!strings.EqualFold(one(resp.Header, "x-ms-immutability-policy-mode"), "locked") || len(resp.Header.Values("Content-Encoding")) > 0 {
		return nil, time.Time{}, "", azureFailure
	}
	b, e := bounded(resp.Body, maxWire)
	if e != nil || hash(b) != c.Digest {
		return nil, time.Time{}, "", azureFailure
	}
	return b, until, id, nil
}
func (a azureBlob) load(ctx context.Context, c checkpoint) ([]byte, time.Time, error) {
	b, t, _, e := a.get(ctx, c)
	return b, t, e
}

type b2Store struct {
	client         *s3.Client
	bucket, prefix string
}

func b2Client(region, id, key string, client *http.Client) *s3.Client {
	cfg := aws.Config{Region: region, Credentials: credentials.NewStaticCredentialsProvider(id, key, ""), HTTPClient: client, RetryMaxAttempts: 1,
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired, ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired}
	return s3.NewFromConfig(cfg, func(o *s3.Options) {
		o.BaseEndpoint = aws.String("https://s3." + region + ".backblazeb2.com")
		o.UsePathStyle = true
	})
}
func (s b2Store) key(c checkpoint) *string { return aws.String(s.prefix + c.Digest + ".record") }

var absentB2 = errors.New("no B2 object")

func (s b2Store) get(ctx context.Context, c checkpoint) ([]byte, time.Time, string, error) {
	input := &s3.GetObjectInput{Bucket: &s.bucket, Key: s.key(c)}
	if c.Version != "" {
		input.VersionId = &c.Version
	}
	out, e := s.client.GetObject(ctx, input)
	if e != nil {
		var api smithy.APIError
		if c.Version == "" && errors.As(e, &api) && api.ErrorCode() == "NoSuchKey" {
			return nil, time.Time{}, "", absentB2
		}
		return nil, time.Time{}, "", b2Failure
	}
	defer out.Body.Close()
	id := aws.ToString(out.VersionId)
	if !validVersion(id) || c.Version != "" && id != c.Version {
		return nil, time.Time{}, "", b2Failure
	}
	b, e := bounded(out.Body, maxWire)
	if e != nil || hash(b) != c.Digest {
		return nil, time.Time{}, "", b2Failure
	}
	// B2 exposes retention via a separate operation. Bind it to the exact file ID.
	lock, e := s.client.GetObjectRetention(ctx, &s3.GetObjectRetentionInput{Bucket: &s.bucket, Key: s.key(c), VersionId: &id})
	if e != nil || lock.Retention == nil || lock.Retention.Mode != obj.ObjectLockRetentionModeCompliance || lock.Retention.RetainUntilDate == nil {
		return nil, time.Time{}, "", b2Failure
	}
	return b, *lock.Retention.RetainUntilDate, id, nil
}
func (s b2Store) stage(ctx context.Context, c checkpoint, b []byte, until time.Time) (string, error) {
	// B2 may version concurrent writes. Reuse an existing locked match on retry.
	data, t, id, e := s.get(ctx, c)
	if e == nil && bytes.Equal(data, b) && !t.Before(until) {
		return id, nil
	}
	if !errors.Is(e, absentB2) {
		return "", b2Failure
	}
	out, e := s.client.PutObject(ctx, &s3.PutObjectInput{Bucket: &s.bucket, Key: s.key(c), Body: bytes.NewReader(b),
		ObjectLockMode: obj.ObjectLockModeCompliance, ObjectLockRetainUntilDate: &until})
	if e != nil || !validVersion(aws.ToString(out.VersionId)) {
		return "", b2Failure
	}
	return *out.VersionId, nil
}
func (s b2Store) load(ctx context.Context, c checkpoint) ([]byte, time.Time, error) {
	b, t, _, e := s.get(ctx, c)
	return b, t, e
}

// Deployment approval is deliberately distinct from an instruction signature.
// Names are parsed as components, never as arbitrary endpoint URLs.
type deployment struct {
	Domain    string `json:"domain"`
	Bucket    string `json:"s3_bucket"`
	Owner     string `json:"s3_owner"`
	Table     string `json:"dynamodb_table"`
	Account   string `json:"azure_account"`
	Container string `json:"azure_container"`
	Region    string `json:"b2_region"`
	B2Bucket  string `json:"b2_bucket"`
	Vault     string `json:"vault"`
	Public    string `json:"public_key"`
}

func plan(args []string, name string, pub ed25519.PublicKey) (deployment, error) {
	if len(args) != 7 || len(pub) != ed25519.PublicKeySize || !namePattern.MatchString(name) ||
		!bucketRE.MatchString(args[0]) || !ownerRE.MatchString(args[1]) || !azureName.MatchString(args[3]) ||
		!bucketRE.MatchString(args[4]) || strings.Contains(args[4], "--") || !b2Region.MatchString(args[5]) || !bucketRE.MatchString(args[6]) {
		return deployment{}, errors.New("invalid multi-cloud targets")
	}
	match := tableRE.FindStringSubmatch(args[2])
	if match == nil || match[2] == args[1] {
		return deployment{}, errors.New("invalid or collocated ledger account")
	}
	return deployment{"intentlock-multi-deployment-v1", args[0], args[1], args[2], args[3], args[4], args[5], args[6], name, hex.EncodeToString(pub)}, nil
}
func multiBackend(args []string, name string, pub ed25519.PublicKey) (*multi, error) {
	approved, e := plan(args, name, pub)
	if e != nil {
		return nil, e
	}
	sig, e := base64.StdEncoding.Strict().DecodeString(os.Getenv("INTENTLOCK_MULTI_APPROVAL"))
	if e != nil || !ed25519.Verify(pub, canonical(approved), sig) {
		return nil, errors.New("multi-cloud deployment approval required or mismatched")
	}
	primary, e := cloudBackend(args[0], args[1], args[2], name)
	if e != nil {
		return nil, e
	}
	token, id, key := os.Getenv("INTENTLOCK_AZURE_STORAGE_TOKEN"), os.Getenv("INTENTLOCK_B2_KEY_ID"), os.Getenv("INTENTLOCK_B2_APPLICATION_KEY")
	if token == "" || strings.ContainsAny(token, " \r\n\t") || id == "" || key == "" || id == os.Getenv("INTENTLOCK_OBJECT_ACCESS_KEY_ID") || id == os.Getenv("INTENTLOCK_LEDGER_ACCESS_KEY_ID") {
		return nil, errors.New("independent Azure and B2 credentials required")
	}
	prefix := "intentlock/v1/" + name + "/"
	az := azureBlob{vaultHTTP(), "https://" + args[3] + ".blob.core.windows.net/" + args[4] + "/" + prefix, token}
	b2 := b2Store{b2Client(args[5], id, key, vaultHTTP()), args[6], prefix}
	return newMulti(primary, az, b2, hash(canonical(approved))), nil
}

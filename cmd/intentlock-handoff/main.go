// Copyright 2026 Protocol-X. See LICENSE.
// This operator-side reader outputs one verified, retained archive version.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

const archiveLimit = 32 << 20

var (
	bucketName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$`)
	ownerID    = regexp.MustCompile(`^[0-9]{12}$`)
	regionName = regexp.MustCompile(`^[a-z]{2}(?:-[a-z]+)+-[1-9][0-9]*$`)
	digestID   = regexp.MustCompile(`^[a-f0-9]{64}$`)
	errHandoff = errors.New("snapshot handoff unavailable or missing required version, digest or compliance retention")
)

type getter interface {
	GetObject(context.Context, *s3.GetObjectInput, ...func(*s3.Options)) (*s3.GetObjectOutput, error)
}

type handoff struct {
	bucket, owner, version, id string
	retainThrough              time.Time
}

func snapshotKey(h handoff) string {
	return "intentlock/snapshots/" + h.id + ".ils"
}

func (h handoff) valid(now time.Time) bool {
	return bucketName.MatchString(h.bucket) && digestID.MatchString(h.id) &&
		len(h.version) > 0 && len(h.version) <= 1024 && h.version != "null" &&
		strings.IndexFunc(h.version, func(r rune) bool { return r < 33 || r > 126 }) == -1 &&
		h.retainThrough.After(now)
}

func fetch(ctx context.Context, client getter, h handoff, now time.Time) ([]byte, error) {
	if !h.valid(now) || !ownerID.MatchString(h.owner) {
		return nil, errHandoff
	}
	out, err := client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: &h.bucket, Key: aws.String(snapshotKey(h)),
		ExpectedBucketOwner: &h.owner, VersionId: &h.version,
	})
	if err != nil {
		return nil, objectReadError(err)
	}
	if out == nil || out.Body == nil {
		return nil, errHandoff
	}
	defer out.Body.Close()
	if aws.ToString(out.VersionId) != h.version || out.ObjectLockMode != types.ObjectLockModeCompliance ||
		out.ObjectLockRetainUntilDate == nil || out.ObjectLockRetainUntilDate.Before(h.retainThrough) {
		return nil, errHandoff
	}
	return readArchive(out.Body, aws.ToInt64(out.ContentLength), h.id)
}

func readArchive(body io.Reader, length int64, digest string) ([]byte, error) {
	if length <= 0 || length > archiveLimit {
		return nil, errHandoff
	}
	data, err := io.ReadAll(io.LimitReader(body, length+1))
	if err != nil {
		return nil, providerError(err)
	}
	sum := sha256.Sum256(data)
	if int64(len(data)) != length || hex.EncodeToString(sum[:]) != digest {
		return nil, errHandoff
	}
	return data, nil
}

func run(args []string) error {
	if len(args) > 0 && args[0] == "monitor" {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		client := handoffHTTP()
		defer client.CloseIdleConnections()
		return runMonitor(ctx, client, args[1:], os.Stdout)
	}
	if len(args) > 0 && (args[0] == "repair" || args[0] == "failback") {
		client := handoffHTTP()
		defer client.CloseIdleConnections()
		if args[0] == "repair" {
			return runRepairWith(context.Background(), client, args[1:], os.Stdout, os.Stderr)
		}
		return runFailbackWith(context.Background(), client, args[1:], os.Stdout, os.Stderr)
	}
	if len(args) > 0 && args[0] == "failover" {
		return runFailover(args[1:])
	}
	if len(args) == 6 && (args[0] == "azure" || args[0] == "b2") {
		return runCloud(args)
	}
	if len(args) != 6 || !regionName.MatchString(args[0]) {
		return errors.New("usage: intentlock-handoff REGION BUCKET EXPECTED_OWNER VERSION SHA256 RETAIN_THROUGH_UTC\n       intentlock-handoff azure ACCOUNT CONTAINER VERSION SHA256 RETAIN_THROUGH_UTC\n       intentlock-handoff b2 REGION BUCKET VERSION SHA256 RETAIN_THROUGH_UTC")
	}
	h, err := parseHandoff(args[1], args[3], args[4], args[5])
	if err != nil {
		return errHandoff
	}
	h.owner = args[2]
	httpClient := handoffHTTP()
	defer httpClient.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	raw, err := fetchPinned(ctx, httpClient, "s3", args[0], h)
	if err != nil {
		return err
	}
	return emit(raw, h)
}

func s3Client(region string, client *http.Client) (*s3.Client, error) {
	access := os.Getenv("INTENTLOCK_HANDOFF_ACCESS_KEY_ID")
	secret := os.Getenv("INTENTLOCK_HANDOFF_SECRET_ACCESS_KEY")
	token := os.Getenv("INTENTLOCK_HANDOFF_SESSION_TOKEN")
	if access == "" || secret == "" || token == "" {
		return nil, errors.New("a temporary read-only handoff role session is required")
	}
	return newS3Client(region, access, secret, token, client), nil
}

func newS3Client(region, access, secret, token string, client *http.Client) *s3.Client {
	return s3.NewFromConfig(aws.Config{
		Region: region, Credentials: credentials.NewStaticCredentialsProvider(access, secret, token),
		HTTPClient: client, RetryMaxAttempts: 1,
	})
}

func parseHandoff(bucket, version, digest, deadline string) (handoff, error) {
	until, err := time.Parse(time.RFC3339, deadline)
	h := handoff{bucket: bucket, version: version, id: digest, retainThrough: until}
	if err != nil || until.UTC().Format(time.RFC3339) != deadline || !h.valid(time.Now()) {
		return handoff{}, errHandoff
	}
	return h, nil
}

func handoffHTTP() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DisableCompression = true
	return &http.Client{Transport: transport, Timeout: 25 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func emit(raw []byte, h handoff) error {
	if !h.retainThrough.After(time.Now()) {
		return errHandoff
	}
	_, err := os.Stdout.Write(raw)
	return err
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

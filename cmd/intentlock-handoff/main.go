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
	"regexp"
	"strings"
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

func (h handoff) valid(now time.Time) bool {
	return bucketName.MatchString(h.bucket) && ownerID.MatchString(h.owner) && digestID.MatchString(h.id) &&
		len(h.version) > 0 && len(h.version) <= 1024 && h.version != "null" &&
		strings.IndexFunc(h.version, func(r rune) bool { return r < 33 || r > 126 }) == -1 &&
		h.retainThrough.After(now)
}

func fetch(ctx context.Context, client getter, h handoff, now time.Time) ([]byte, error) {
	if !h.valid(now) {
		return nil, errHandoff
	}
	out, err := client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: &h.bucket, Key: aws.String("intentlock/snapshots/" + h.id + ".ils"),
		ExpectedBucketOwner: &h.owner, VersionId: &h.version,
	})
	if err != nil || out == nil || out.Body == nil {
		return nil, errHandoff
	}
	defer out.Body.Close()
	length := aws.ToInt64(out.ContentLength)
	if aws.ToString(out.VersionId) != h.version || out.ObjectLockMode != types.ObjectLockModeCompliance ||
		out.ObjectLockRetainUntilDate == nil || out.ObjectLockRetainUntilDate.Before(h.retainThrough) ||
		length <= 0 || length > archiveLimit {
		return nil, errHandoff
	}
	data, err := io.ReadAll(io.LimitReader(out.Body, length+1))
	sum := sha256.Sum256(data)
	if err != nil || int64(len(data)) != length || hex.EncodeToString(sum[:]) != h.id {
		return nil, errHandoff
	}
	return data, nil
}

func run(args []string) error {
	if len(args) != 6 || !regionName.MatchString(args[0]) {
		return errors.New("usage: intentlock-handoff REGION BUCKET EXPECTED_OWNER VERSION SNAPSHOT_SHA256 RETAIN_THROUGH_UTC")
	}
	until, err := time.Parse(time.RFC3339, args[5])
	if err != nil || until.UTC().Format(time.RFC3339) != args[5] {
		return errHandoff
	}
	h := handoff{bucket: args[1], owner: args[2], version: args[3], id: args[4], retainThrough: until}
	access := os.Getenv("INTENTLOCK_HANDOFF_ACCESS_KEY_ID")
	secret := os.Getenv("INTENTLOCK_HANDOFF_SECRET_ACCESS_KEY")
	token := os.Getenv("INTENTLOCK_HANDOFF_SESSION_TOKEN")
	if access == "" || secret == "" || token == "" {
		return errors.New("a temporary read-only handoff role session is required")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	defer transport.CloseIdleConnections()
	httpClient := &http.Client{Transport: transport, Timeout: 25 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	client := s3.NewFromConfig(aws.Config{
		Region: args[0], Credentials: credentials.NewStaticCredentialsProvider(access, secret, token),
		HTTPClient: httpClient, RetryMaxAttempts: 1,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	raw, err := fetch(ctx, client, h, time.Now())
	if err != nil {
		return err
	}
	if !until.After(time.Now()) {
		return errHandoff
	}
	_, err = os.Stdout.Write(raw)
	return err
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

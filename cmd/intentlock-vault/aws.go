// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	db "github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	obj "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
)

var (
	bucketRE      = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$`)
	ownerRE       = regexp.MustCompile(`^[0-9]{12}$`)
	tableRE       = regexp.MustCompile(`^arn:aws:dynamodb:([a-z]{2}-[a-z]+-[0-9]+):([0-9]{12}):table/[a-zA-Z0-9_.-]{3,255}$`)
	objectFailure = errors.New("object unavailable or missing compliance evidence")
	ledgerFailure = errors.New("independent ledger unavailable or malformed")
)

type cloud struct {
	objects                    *s3.Client
	ledger                     *dynamodb.Client
	bucket, owner, table, name string
}

// Use two explicit temporary role sessions. Never consult profiles, instance
// metadata, alternate endpoints, credential processes or proxy variables.
func cloudBackend(bucket, owner, table, name string) (*cloud, error) {
	m := tableRE.FindStringSubmatch(table)
	if m == nil || m[2] == owner || !bucketRE.MatchString(bucket) || !ownerRE.MatchString(owner) || !namePattern.MatchString(name) {
		return nil, errors.New("invalid AWS target")
	}
	cfg := func(prefix string) (aws.Config, error) {
		id, secret, token := os.Getenv(prefix+"_ACCESS_KEY_ID"), os.Getenv(prefix+"_SECRET_ACCESS_KEY"), os.Getenv(prefix+"_SESSION_TOKEN")
		if id == "" || secret == "" || token == "" {
			return aws.Config{}, errors.New("temporary role sessions required")
		}
		client := vaultHTTP()
		return aws.Config{Region: m[1], Credentials: credentials.NewStaticCredentialsProvider(id, secret, token), HTTPClient: client, RetryMaxAttempts: 1}, nil
	}
	a, e := cfg("INTENTLOCK_OBJECT")
	if e != nil {
		return nil, e
	}
	b, e := cfg("INTENTLOCK_LEDGER")
	if e != nil {
		return nil, e
	}
	if os.Getenv("INTENTLOCK_OBJECT_ACCESS_KEY_ID") == os.Getenv("INTENTLOCK_LEDGER_ACCESS_KEY_ID") {
		return nil, errors.New("separate role sessions required")
	}
	return &cloud{s3.NewFromConfig(a), dynamodb.NewFromConfig(b), bucket, owner, table, name}, nil
}
func (*cloud) requiresRetention() bool { return true }
func (s *cloud) key(c checkpoint) string {
	return "intentlock/v1/" + s.name + "/" + c.Digest + ".record"
}
func checksum(c checkpoint) string {
	b, _ := hex.DecodeString(c.Digest)
	return base64.StdEncoding.EncodeToString(b)
}
func (s *cloud) stage(ctx context.Context, c checkpoint, b []byte, until time.Time) (string, error) {
	out, e := s.objects.PutObject(ctx, &s3.PutObjectInput{
		Bucket: &s.bucket, Key: aws.String(s.key(c)), ExpectedBucketOwner: &s.owner, IfNoneMatch: aws.String("*"),
		Body: bytes.NewReader(b), ChecksumSHA256: aws.String(checksum(c)),
		ObjectLockMode: obj.ObjectLockModeCompliance, ObjectLockRetainUntilDate: &until,
	})
	if e != nil {
		// After a crash or concurrent identical writer, reuse only a fully
		// verified, retained version. A fresh GetObject by version follows.
		var api smithy.APIError
		if !errors.As(e, &api) || api.ErrorCode() != "PreconditionFailed" {
			return "", objectFailure
		}
		data, retained, version, err := s.get(ctx, c, nil)
		if err != nil || !bytes.Equal(data, b) || retained.Before(until) {
			return "", objectFailure
		}
		return version, nil
	}
	version := aws.ToString(out.VersionId)
	if version == "" || version == "null" {
		return "", objectFailure
	}
	return version, nil
}
func (s *cloud) get(ctx context.Context, c checkpoint, version *string) ([]byte, time.Time, string, error) {
	out, e := s.objects.GetObject(ctx, &s3.GetObjectInput{Bucket: &s.bucket, Key: aws.String(s.key(c)), ExpectedBucketOwner: &s.owner, VersionId: version, ChecksumMode: obj.ChecksumModeEnabled})
	if e != nil {
		return nil, time.Time{}, "", objectFailure
	}
	defer out.Body.Close()
	id := aws.ToString(out.VersionId)
	if id == "" || id == "null" || version != nil && id != *version || out.ObjectLockMode != obj.ObjectLockModeCompliance || out.ObjectLockRetainUntilDate == nil || aws.ToString(out.ChecksumSHA256) != checksum(c) {
		return nil, time.Time{}, "", objectFailure
	}
	b, e := bounded(out.Body, maxWire)
	if e != nil || hash(b) != c.Digest {
		return nil, time.Time{}, "", objectFailure
	}
	return b, *out.ObjectLockRetainUntilDate, id, nil
}
func (s *cloud) load(ctx context.Context, c checkpoint) ([]byte, time.Time, error) {
	if !validVersion(c.Version) {
		return nil, time.Time{}, manifestFailure
	}
	b, t, _, e := s.get(ctx, c, &c.Version)
	return b, t, e
}

type item = map[string]db.AttributeValue

func (s *cloud) index(n uint64) item {
	return item{"vault": &db.AttributeValueMemberS{Value: s.name}, "epoch": &db.AttributeValueMemberN{Value: strconv.FormatUint(n, 10)}}
}
func (s *cloud) parse(row item) (checkpoint, error) {
	name, a := row["vault"].(*db.AttributeValueMemberS)
	seq, b := row["epoch"].(*db.AttributeValueMemberN)
	dig, c := row["digest"].(*db.AttributeValueMemberS)
	ver, d := row["version"].(*db.AttributeValueMemberS)
	if !a || !b || !c || !d || name.Value != s.name || len(row) != 4 {
		return checkpoint{}, ledgerFailure
	}
	n, e := strconv.ParseUint(seq.Value, 10, 64)
	cp := checkpoint{n, dig.Value, ver.Value}
	if e != nil || !cp.valid() || strings.TrimLeft(seq.Value, "0") != seq.Value {
		return checkpoint{}, ledgerFailure
	}
	return cp, nil
}
func (s *cloud) head(ctx context.Context) (checkpoint, error) {
	out, e := s.ledger.Query(ctx, &dynamodb.QueryInput{
		TableName: &s.table, KeyConditionExpression: aws.String("#v = :v"),
		ExpressionAttributeNames: map[string]string{"#v": "vault"}, ExpressionAttributeValues: item{":v": &db.AttributeValueMemberS{Value: s.name}},
		ConsistentRead: aws.Bool(true), ScanIndexForward: aws.Bool(false), Limit: aws.Int32(1),
	})
	if e != nil || out.Items == nil || len(out.Items) > 1 {
		return checkpoint{}, ledgerFailure
	}
	if len(out.Items) == 0 {
		if len(out.LastEvaluatedKey) > 0 || out.Count != 0 {
			return checkpoint{}, ledgerFailure
		}
		return checkpoint{}, nil
	}
	return s.parse(out.Items[0])
}
func (s *cloud) at(ctx context.Context, n uint64) (checkpoint, error) {
	out, e := s.ledger.GetItem(ctx, &dynamodb.GetItemInput{TableName: &s.table, Key: s.index(n), ConsistentRead: aws.Bool(true)})
	if e != nil {
		return checkpoint{}, ledgerFailure
	}
	c, e := s.parse(out.Item)
	if e != nil || c.Epoch != n {
		return checkpoint{}, ledgerFailure
	}
	return c, nil
}
func (s *cloud) appendCheckpoint(ctx context.Context, c checkpoint) error {
	row := s.index(c.Epoch)
	row["digest"] = &db.AttributeValueMemberS{Value: c.Digest}
	row["version"] = &db.AttributeValueMemberS{Value: c.Version}
	_, err := s.ledger.PutItem(ctx, &dynamodb.PutItemInput{TableName: &s.table, Item: row,
		ConditionExpression:      aws.String("attribute_not_exists(#v) AND attribute_not_exists(#n)"),
		ExpressionAttributeNames: map[string]string{"#v": "vault", "#n": "epoch"}})
	if err != nil {
		return conflict
	}
	return nil
}

// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"context"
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
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

var (
	azureAccount = regexp.MustCompile(`^[a-z0-9]{3,24}$`)
	b2Region     = regexp.MustCompile(`^[a-z]{2}-[a-z0-9]{2,16}-[0-9]{3}$`)
)

func validAzureVersion(version string) bool {
	_, err := time.Parse(time.RFC3339Nano, version)
	return err == nil && strings.HasSuffix(version, "Z") && len(version) <= 40
}

func singleHeader(header http.Header, name string) string {
	values := header.Values(name)
	if len(values) != 1 {
		return ""
	}
	return values[0]
}

func fetchAzure(ctx context.Context, client *http.Client, account, token string, h handoff) ([]byte, error) {
	if !azureAccount.MatchString(account) || !h.valid(time.Now()) || strings.Contains(h.bucket, "--") ||
		!validAzureVersion(h.version) {
		return nil, errHandoff
	}
	address := "https://" + account + ".blob.core.windows.net/" + h.bucket + "/" + snapshotKey(h) +
		"?versionid=" + url.QueryEscape(h.version)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, errHandoff
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("x-ms-version", "2023-11-03")
	req.Header.Set("x-ms-date", time.Now().UTC().Format(http.TimeFormat))
	resp, err := client.Do(req)
	if err != nil {
		return nil, providerError(err)
	}
	defer resp.Body.Close()
	if outageStatus(resp.StatusCode) {
		return nil, errProviderUnavailable
	}
	if resp.StatusCode == http.StatusNotFound && singleHeader(resp.Header, "x-ms-error-code") == "BlobNotFound" {
		return nil, errReplicaMissing
	}
	until, err := http.ParseTime(singleHeader(resp.Header, "x-ms-immutability-policy-until-date"))
	if resp.StatusCode != http.StatusOK || singleHeader(resp.Header, "x-ms-version-id") != h.version ||
		!strings.EqualFold(singleHeader(resp.Header, "x-ms-immutability-policy-mode"), "locked") ||
		len(resp.Header.Values("Content-Encoding")) != 0 || err != nil || until.Before(h.retainThrough) {
		return nil, errHandoff
	}
	return readArchive(resp.Body, resp.ContentLength, h.id)
}

type b2Getter interface {
	getter
	GetObjectRetention(context.Context, *s3.GetObjectRetentionInput, ...func(*s3.Options)) (*s3.GetObjectRetentionOutput, error)
}

func fetchB2(ctx context.Context, client b2Getter, h handoff) ([]byte, error) {
	if !h.valid(time.Now()) {
		return nil, errHandoff
	}
	key := snapshotKey(h)
	obj, err := client.GetObject(ctx, &s3.GetObjectInput{Bucket: &h.bucket, Key: &key, VersionId: &h.version})
	if err != nil {
		return nil, objectReadError(err)
	}
	if obj == nil || obj.Body == nil {
		return nil, errHandoff
	}
	defer obj.Body.Close()
	if aws.ToString(obj.VersionId) != h.version || aws.ToString(obj.ContentEncoding) != "" {
		return nil, errHandoff
	}
	data, err := readArchive(obj.Body, aws.ToInt64(obj.ContentLength), h.id)
	if err != nil {
		return nil, err
	}
	lock, err := client.GetObjectRetention(ctx, &s3.GetObjectRetentionInput{Bucket: &h.bucket, Key: &key, VersionId: &h.version})
	if err != nil {
		return nil, providerError(err)
	}
	if lock == nil || lock.Retention == nil || lock.Retention.Mode != types.ObjectLockRetentionModeCompliance ||
		lock.Retention.RetainUntilDate == nil || lock.Retention.RetainUntilDate.Before(h.retainThrough) {
		return nil, errHandoff
	}
	return data, nil
}

func runCloud(args []string) error {
	h, err := parseHandoff(args[2], args[3], args[4], args[5])
	if err != nil {
		return err
	}
	client := handoffHTTP()
	defer client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), client.Timeout)
	defer cancel()
	raw, err := fetchPinned(ctx, client, args[0], args[1], h)
	if err != nil {
		return err
	}
	return emit(raw, h)
}

func fetchPinned(ctx context.Context, client *http.Client, provider, location string, h handoff) ([]byte, error) {
	switch provider {
	case "s3":
		s3, err := s3Client(location, client)
		if err != nil {
			return nil, err
		}
		return fetch(ctx, s3, h, time.Now())
	case "azure":
		token := os.Getenv("INTENTLOCK_AZURE_STORAGE_TOKEN")
		if token == "" {
			return nil, errors.New("an Azure Storage bearer token is required")
		}
		return fetchAzure(ctx, client, location, token, h)
	case "b2":
		if !b2Region.MatchString(location) {
			return nil, errHandoff
		}
		id, secret := os.Getenv("INTENTLOCK_B2_KEY_ID"), os.Getenv("INTENTLOCK_B2_APPLICATION_KEY")
		if id == "" || secret == "" {
			return nil, errors.New("a Backblaze B2 application key is required")
		}
		b2 := s3.NewFromConfig(aws.Config{
			Region: location, Credentials: credentials.NewStaticCredentialsProvider(id, secret, ""),
			HTTPClient: client, RetryMaxAttempts: 1,
			RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
			ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired,
		}, func(o *s3.Options) {
			o.BaseEndpoint = aws.String("https://s3." + location + ".backblazeb2.com")
			o.UsePathStyle = true
		})
		return fetchB2(ctx, b2, h)
	default:
		return nil, errHandoff
	}
}

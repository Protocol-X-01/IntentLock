// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"os"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

func stageReplica(ctx context.Context, httpClient *http.Client, r replica, h handoff, data []byte) (string, error) {
	if ctx.Err() != nil {
		return "", errRepair
	}
	var client *s3.Client
	input := s3.PutObjectInput{
		Bucket: &h.bucket, Key: aws.String(snapshotKey(h)), Body: bytes.NewReader(data),
		ContentLength: aws.Int64(int64(len(data))), ContentType: aws.String("application/octet-stream"),
		ObjectLockMode: types.ObjectLockModeCompliance, ObjectLockRetainUntilDate: &h.retainThrough,
		ServerSideEncryption: types.ServerSideEncryptionAes256,
	}
	switch r.Provider {
	case "s3":
		id := os.Getenv("INTENTLOCK_REPAIR_AWS_ACCESS_KEY_ID")
		secret := os.Getenv("INTENTLOCK_REPAIR_AWS_SECRET_ACCESS_KEY")
		token := os.Getenv("INTENTLOCK_REPAIR_AWS_SESSION_TOKEN")
		if id == "" || secret == "" || token == "" {
			return "", errors.New("a temporary S3 repair role session is required")
		}
		client = newS3Client(r.Location, id, secret, token, httpClient)
		input.ExpectedBucketOwner = &h.owner
		sum := sha256.Sum256(data)
		input.ChecksumAlgorithm = types.ChecksumAlgorithmSha256
		input.ChecksumSHA256 = aws.String(base64.StdEncoding.EncodeToString(sum[:]))
	case "b2":
		id, secret := os.Getenv("INTENTLOCK_REPAIR_B2_KEY_ID"), os.Getenv("INTENTLOCK_REPAIR_B2_APPLICATION_KEY")
		if id == "" || secret == "" {
			return "", errors.New("a Backblaze B2 repair key is required")
		}
		return stageB2(ctx, httpClient, r.Location, id, secret, h, data)
	case "azure":
		token := os.Getenv("INTENTLOCK_REPAIR_AZURE_STORAGE_TOKEN")
		if token == "" {
			return "", errors.New("an Azure Storage repair bearer token is required")
		}
		return stageAzure(ctx, httpClient, r.Location, token, h, data)
	default:
		return "", errRepair
	}
	staged, err := client.PutObject(ctx, &input)
	if err != nil {
		return "", providerError(err)
	}
	if staged == nil {
		return "", errRepair
	}
	return aws.ToString(staged.VersionId), nil
}

func stageAzure(ctx context.Context, client *http.Client, account, token string, h handoff, data []byte) (string, error) {
	address := "https://" + account + ".blob.core.windows.net/" + h.bucket + "/" + snapshotKey(h)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, address, bytes.NewReader(data))
	if err != nil {
		return "", errRepair
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("x-ms-version", "2023-11-03")
	req.Header.Set("x-ms-date", time.Now().UTC().Format(http.TimeFormat))
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("x-ms-blob-type", "BlockBlob")
	req.Header.Set("x-ms-immutability-policy-mode", "Locked")
	req.Header.Set("x-ms-immutability-policy-until-date", h.retainThrough.UTC().Format(http.TimeFormat))
	resp, err := client.Do(req)
	if err != nil {
		return "", providerError(err)
	}
	defer resp.Body.Close()
	if outageStatus(resp.StatusCode) {
		return "", errProviderUnavailable
	}
	if resp.StatusCode != http.StatusCreated {
		return "", errHandoff
	}
	return singleHeader(resp.Header, "x-ms-version-id"), nil
}

// Copyright 2026 Protocol-X. See LICENSE.
package main

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var (
	b2NativeAPI  = regexp.MustCompile(`^https://api[0-9]+\.backblazeb2\.com$`)
	b2UploadHost = regexp.MustCompile(`^[a-z0-9-]+\.(backblaze\.com|backblazeb2\.com)$`)
)

func stageB2(ctx context.Context, client *http.Client, region, id, secret string, h handoff, data []byte) (string, error) {
	var auth struct {
		Account string `json:"accountId"`
		Token   string `json:"authorizationToken"`
		API     struct {
			Storage struct {
				Native string `json:"apiUrl"`
				S3     string `json:"s3ApiUrl"`
			} `json:"storageApi"`
		} `json:"apiInfo"`
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"https://api.backblazeb2.com/b2api/v4/b2_authorize_account", nil)
	if err != nil {
		return "", errRepair
	}
	req.SetBasicAuth(id, secret)
	if err := b2NativeJSON(client, req, &auth); err != nil {
		return "", err
	}
	api := auth.API.Storage.Native
	if auth.Account == "" || auth.Token == "" || !b2NativeAPI.MatchString(api) ||
		auth.API.Storage.S3 != "https://s3."+region+".backblazeb2.com" {
		return "", errRepair
	}
	post := func(operation string, input map[string]string, output any) error {
		// The input contains provider identifiers only, so JSON encoding cannot fail.
		body, _ := json.Marshal(input)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, api+"/b2api/v4/"+operation, bytes.NewReader(body))
		if err != nil {
			return errRepair
		}
		req.Header.Set("Authorization", auth.Token)
		req.Header.Set("Content-Type", "application/json")
		return b2NativeJSON(client, req, output)
	}
	var listing struct {
		Buckets []struct {
			ID   string `json:"bucketId"`
			Name string `json:"bucketName"`
			Type string `json:"bucketType"`
			Lock struct {
				Value struct {
					Enabled bool `json:"isFileLockEnabled"`
				} `json:"value"`
			} `json:"fileLockConfiguration"`
		} `json:"buckets"`
	}
	if err := post("b2_list_buckets", map[string]string{"accountId": auth.Account, "bucketName": h.bucket}, &listing); err != nil {
		return "", err
	}
	if len(listing.Buckets) != 1 || listing.Buckets[0].Name != h.bucket ||
		listing.Buckets[0].Type != "allPrivate" || listing.Buckets[0].ID == "" || !listing.Buckets[0].Lock.Value.Enabled {
		return "", errRepair
	}
	bucketID := listing.Buckets[0].ID
	var upload struct {
		Bucket string `json:"bucketId"`
		URL    string `json:"uploadUrl"`
		Token  string `json:"authorizationToken"`
	}
	if err := post("b2_get_upload_url", map[string]string{"bucketId": bucketID}, &upload); err != nil {
		return "", err
	}
	address, err := url.Parse(upload.URL)
	if err != nil || address.Scheme != "https" || address.User != nil || address.RawQuery != "" ||
		address.Fragment != "" || !b2UploadHost.MatchString(address.Host) || !strings.HasPrefix(address.Path, "/b2api/") ||
		upload.Token == "" || upload.Bucket != bucketID {
		return "", errRepair
	}
	req, err = http.NewRequestWithContext(ctx, http.MethodPost, address.String(), bytes.NewReader(data))
	if err != nil {
		return "", errRepair
	}
	key := snapshotKey(h)
	req.Header.Set("Authorization", upload.Token)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-Bz-File-Name", url.PathEscape(key))
	// B2 requires SHA-1 as its upload checksum. The handoff remains pinned by SHA-256.
	req.Header.Set("X-Bz-Content-Sha1", fmt.Sprintf("%x", sha1.Sum(data)))
	req.Header.Set("X-Bz-File-Retention-Mode", "compliance")
	req.Header.Set("X-Bz-File-Retention-Retain-Until-Timestamp", strconv.FormatInt(h.retainThrough.UnixMilli(), 10))
	req.Header.Set("X-Bz-Server-Side-Encryption", "AES256")
	var uploaded struct {
		Bucket  string `json:"bucketId"`
		Name    string `json:"fileName"`
		Version string `json:"fileId"`
	}
	if err := b2NativeJSON(client, req, &uploaded); err != nil {
		return "", err
	}
	if uploaded.Bucket != bucketID || uploaded.Name != key {
		return "", errRepair
	}
	return uploaded.Version, nil
}

func b2NativeJSON(client *http.Client, req *http.Request, output any) error {
	resp, err := client.Do(req)
	if err != nil {
		return providerError(err)
	}
	defer resp.Body.Close()
	if outageStatus(resp.StatusCode) {
		return errProviderUnavailable
	}
	const limit = 64 << 10
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("B2 repair API returned HTTP %d: %w", resp.StatusCode, errRepair)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(raw) > limit || json.Unmarshal(raw, output) != nil {
		return errRepair
	}
	return nil
}

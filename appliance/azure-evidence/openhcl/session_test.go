// Copyright 2026 Protocol-X. See LICENSE.
package openhcl

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestTLSChallenges(t *testing.T) {
	manifest, nonce := sha256.Sum256([]byte("approved local fixture")), sha256.Sum256([]byte("fresh test nonce"))
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		result, err := SessionChallenges(*r.TLS, manifest, nonce)
		if err != nil {
			http.Error(w, "challenge derivation failed", http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(result)
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()

	exchange := func() (Challenges, tls.ConnectionState) {
		t.Helper()
		client := server.Client()
		client.CloseIdleConnections()
		reply, err := client.Get(server.URL)
		if err != nil {
			t.Fatal(err)
		}
		defer reply.Body.Close()
		if reply.StatusCode != http.StatusOK || reply.TLS == nil {
			t.Fatal("TLS fixture refused")
		}
		var theirs Challenges
		if err := json.NewDecoder(reply.Body).Decode(&theirs); err != nil {
			t.Fatal(err)
		}
		ours, err := SessionChallenges(*reply.TLS, manifest, nonce)
		if err != nil || ours != theirs {
			t.Fatalf("guest and verifier disagree: %v", err)
		}
		return ours, *reply.TLS
	}
	first, state := exchange()
	for _, item := range []struct {
		name             string
		image, challenge [32]byte
	}{
		{"changed manifest", sha256.Sum256([]byte("changed image")), nonce},
		{"changed nonce", manifest, sha256.Sum256([]byte("new nonce"))},
	} {
		t.Run(item.name, func(t *testing.T) {
			changed, err := SessionChallenges(state, item.image, item.challenge)
			if err != nil || changed.SNP == first.SNP || changed.TPM == first.TPM {
				t.Fatalf("both derivatives must change: %v", err)
			}
		})
	}
	later, _ := exchange()
	if later.SNP == first.SNP || later.TPM == first.TPM {
		t.Fatal("TLS reconnect did not produce distinct challenges")
	}
	if _, err := SessionChallenges(tls.ConnectionState{}, manifest, nonce); err == nil {
		t.Fatal("incomplete handshake accepted")
	}
}

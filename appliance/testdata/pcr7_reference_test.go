// Copyright 2026 Protocol-X.
package main

import "testing"

func TestSecureBootPrefix(t *testing.T) {
	platform, message, quote := signedFixture(t)
	platform.SecurePrefix = hash([]byte("opaque earlier measured firmware event"))
	if len(platform.digest()) != 32 {
		t.Fatal("valid prefix")
	}
	// The existing fixture's capture of platform is immutable. Its original quote
	// must stop verifying when an independently measured prefix is changed.
	if platform.check(message, quote(nil, false)) {
		t.Fatal("accepted changed prefix")
	}
	platform.SecurePrefix = "bad"
	if platform.digest() != nil {
		t.Fatal("accepted malformed prefix")
	}
}

// Copyright 2024 The Gorilla WebSocket Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package websocket

import (
	"crypto/rand"
	"testing"
)

// TestMaskKeyUsesCryptoRand checks that client frame mask keys come from a
// cryptographically secure source, as required by RFC 6455 section 5.3
// (GO-2026-6278).
func TestMaskKeyUsesCryptoRand(t *testing.T) {
	if maskRand != rand.Reader {
		t.Fatal("maskRand must default to crypto/rand.Reader")
	}

	const n = 1000
	seen := make(map[[4]byte]struct{}, n)
	for i := 0; i < n; i++ {
		seen[newMaskKey()] = struct{}{}
	}
	// With 32-bit keys from a strong source, collisions among 1000 draws are
	// very unlikely (about 1e-4). Allow a few to keep the test stable.
	if len(seen) < n-5 {
		t.Fatalf("got %d distinct mask keys out of %d, want close to %d", len(seen), n, n)
	}
}

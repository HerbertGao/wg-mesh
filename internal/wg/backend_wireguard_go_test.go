//go:build windows || darwin

package wg

import (
	"testing"

	"github.com/vincent-163/wg-mesh/internal/crypto"
)

func TestWireGuardGoHelpers(t *testing.T) {
	k, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	h, err := keyB64ToHex(k.Base64())
	if err != nil {
		t.Fatalf("keyB64ToHex: %v", err)
	}
	if len(h) != 64 {
		t.Fatalf("expected 64-char hex key, got %d", len(h))
	}
	back, err := keyHexToB64(h)
	if err != nil {
		t.Fatalf("keyHexToB64: %v", err)
	}
	if back != k.Base64() {
		t.Fatalf("round-trip mismatch: got %q want %q", back, k.Base64())
	}

	if got := parseListenPortFromIpcGet("private_key=abc\nlisten_port=43219\n"); got != 43219 {
		t.Fatalf("parseListenPortFromIpcGet: got %d want 43219", got)
	}
	if got := prefixBitsToIPv4Mask(24); got != "255.255.255.0" {
		t.Fatalf("prefixBitsToIPv4Mask(24): got %q", got)
	}
}

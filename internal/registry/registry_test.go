package registry

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/vincent-163/wg-mesh/internal/crypto"
)

func TestRegistryFirstComeFirstServedAndSmallestFreeIP(t *testing.T) {
	dir := t.TempDir()
	regPath := filepath.Join(dir, "ip-registry.json")
	reg, err := NewRegistry("192.168.38.0/24", regPath, "")
	if err != nil {
		t.Fatal(err)
	}

	// First free IP must be 192.168.38.1
	ip1, err := reg.SmallestFreeIP(nil)
	if err != nil || ip1.String() != "192.168.38.1" {
		t.Fatalf("expected 192.168.38.1, got %v (err=%v)", ip1, err)
	}

	_, pubA, _ := crypto.GenerateKeyPair()
	_, pubB, _ := crypto.GenerateKeyPair()

	// Node A registers 192.168.38.1
	changed, _, err := reg.Register("192.168.38.1", pubA, "node-a", 51820, "1.2.3.4:51820", "1.2.3.4:51821", false)
	if err != nil || !changed {
		t.Fatalf("register node A failed: changed=%v err=%v", changed, err)
	}

	// Node A can update dynamic endpoint (NAT/IP roaming)
	changed, _, err = reg.Register("192.168.38.1", pubA, "node-a", 51820, "5.6.7.8:51820", "5.6.7.8:51821", false)
	if err != nil || !changed {
		t.Fatalf("same pubkey endpoint update should succeed: changed=%v err=%v", changed, err)
	}

	// Node B attempting to hijack 192.168.38.1 MUST be rejected!
	_, owner, err := reg.Register("192.168.38.1", pubB, "evil-b", 51820, "9.9.9.9:51820", "9.9.9.9:51821", false)
	if !errors.Is(err, ErrIPConflict) {
		t.Fatalf("expected ErrIPConflict, got %v", err)
	}
	if owner != pubA.Base64() {
		t.Fatalf("expected owner %s, got %s", pubA.Base64(), owner)
	}
	if len(reg.Conflicts()) != 1 {
		t.Fatalf("expected 1 conflict logged, got %d", len(reg.Conflicts()))
	}

	// Smallest free IP must now be 192.168.38.2
	ip2, err := reg.SmallestFreeIP(nil)
	if err != nil || ip2.String() != "192.168.38.2" {
		t.Fatalf("expected 192.168.38.2, got %v (err=%v)", ip2, err)
	}

	// If extraOccupied includes .2, smallest free IP must be .3
	ip3, err := reg.SmallestFreeIP([]string{"192.168.38.2"})
	if err != nil || ip3.String() != "192.168.38.3" {
		t.Fatalf("expected 192.168.38.3, got %v (err=%v)", ip3, err)
	}

	// Reload from disk -> binding must remain permanently locked
	reg2, err := NewRegistry("192.168.38.0/24", regPath, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := reg2.Register("192.168.38.1", pubB, "evil-b", 51820, "", "", false); !errors.Is(err, ErrIPConflict) {
		t.Fatalf("expected persisted ErrIPConflict after reload, got %v", err)
	}
}

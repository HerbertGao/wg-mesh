//go:build darwin

package wg

import "testing"

func TestValidateInterfaceNameDarwin(t *testing.T) {
	if err := ValidateInterfaceName("utun"); err != nil {
		t.Fatalf("utun: %v", err)
	}
	if err := ValidateInterfaceName("utun7"); err != nil {
		t.Fatalf("utun7: %v", err)
	}
	if err := ValidateInterfaceName("wg-mesh0"); err == nil {
		t.Fatal("expected wg-mesh0 to be rejected on darwin")
	}
}
//go:build !darwin

package wg

// validatePlatformInterfaceName applies OS-specific interface name rules beyond the shared IFNAMSIZ checks.
func validatePlatformInterfaceName(name string) error {
	return nil
}
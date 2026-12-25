//go:build darwin

package wg

import "fmt"

func validatePlatformInterfaceName(name string) error {
	if IsDarwinUtunInterfaceName(name) {
		return nil
	}
	return fmt.Errorf("%w: on macOS --iface must be utun or utun[0-9]* (wireguard-go utun); got %q", ErrInvalidInterface, name)
}
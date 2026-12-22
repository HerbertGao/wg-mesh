//go:build linux

package mesh

import (
	"net"
	"os"
	"strings"
)

// detectWSL2Mirrored returns true when running inside WSL2 with networkingMode=mirrored.
//
// In WSL2 mirrored mode, Microsoft's wsl-gns creates the `loopback0` virtual interface and
// installs `ip rule 1: from all ipproto udp lookup 127` (`127.0.0.1 via 169.254.x.x dev loopback0`),
// while Linux kernel WireGuard sockets (created inside the kernel without userspace bind()) are NOT
// registered in Windows HNS/GNS port forwarding. As a result:
//  1. Local proxy injections to 127.0.0.1:<wgPort> are routed out `loopback0` to Windows and silently dropped.
//  2. External/LAN inbound UDP traffic to kernel WireGuard (:51820/:51830) is dropped by Windows.
//
// Binding the local WireGuard proxy to 127.0.0.2 (which falls through to `table local` on `lo`)
// and advertising NativeWGUnavailable so peers use single-layer direct-nat/relay over the userspace
// control socket resolves both issues cleanly without touching host/WSL routing rules.
func detectWSL2Mirrored() bool {
	if _, err := net.InterfaceByName("loopback0"); err != nil {
		return false
	}
	b, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return false
	}
	rel := strings.ToLower(string(b))
	return strings.Contains(rel, "wsl") || strings.Contains(rel, "microsoft")
}

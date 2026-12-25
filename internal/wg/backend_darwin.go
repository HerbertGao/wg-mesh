//go:build darwin

package wg

import (
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

type platformBackend struct {
	dev          *device.Device
	tunDev       tun.Device
	appliedRoute string
}

// normalizeDarwinTunName ensures the requested interface name is accepted by macOS utun_control.
// macOS only permits "utun" (auto-assign next free utunN) or "utun<N>". Any Linux-style name such as
// "wg-mesh0" or "wg-mesh37" is transparently mapped to "utun" so CLI flags stay portable across OSes.
func normalizeDarwinTunName(requested string) string {
	if requested == "utun" {
		return "utun"
	}
	if strings.HasPrefix(requested, "utun") && len(requested) > 4 {
		allDigits := true
		for i := 4; i < len(requested); i++ {
			if requested[i] < '0' || requested[i] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			return requested
		}
	}
	return "utun"
}

func configureDarwinInterfaceIP(iface string, oldIP netip.Addr, ip netip.Addr, prefixBits int, mtu int) error {
	if oldIP.IsValid() && oldIP != ip {
		_, _ = exec.Command("/sbin/ifconfig", iface, "inet", oldIP.String(), "delete").CombinedOutput()
	}

	ipStr := ip.String()
	maskStr := prefixBitsToIPv4Mask(prefixBits)

	// macOS utun is point-to-point: assign local and peer endpoint as <ip> <ip> with subnet mask + MTU + up.
	out, err := exec.Command(
		"/sbin/ifconfig", iface,
		"inet", ipStr, ipStr,
		"netmask", maskStr,
		"mtu", strconv.Itoa(mtu),
		"up",
	).CombinedOutput()
	if err != nil {
		return fmt.Errorf("ifconfig %s %s/%d: %w (%s)", iface, ipStr, prefixBits, err, strings.TrimSpace(string(out)))
	}

	// Point-to-point utun interfaces do not install a connected subnet route automatically on macOS.
	subnetCIDR := netip.PrefixFrom(ip, prefixBits).Masked().String()
	if out, err := exec.Command("/sbin/route", "-n", "add", "-inet", subnetCIDR, "-interface", iface).CombinedOutput(); err != nil {
		// If a stale route for this mesh subnet already exists, update or replace it cleanly.
		if _, errChg := exec.Command("/sbin/route", "-n", "change", "-inet", subnetCIDR, "-interface", iface).CombinedOutput(); errChg != nil {
			_, _ = exec.Command("/sbin/route", "-n", "delete", "-inet", subnetCIDR).CombinedOutput()
			if out2, err2 := exec.Command("/sbin/route", "-n", "add", "-inet", subnetCIDR, "-interface", iface).CombinedOutput(); err2 != nil {
				return fmt.Errorf("route add -inet %s -interface %s: %w (%s; retry: %s)",
					subnetCIDR, iface, err2, strings.TrimSpace(string(out)), strings.TrimSpace(string(out2)))
			}
		}
	}
	return nil
}

func (m *Manager) ensureInterfaceLocked() error {
	if !m.ifaceCreated {
		requested := m.iface
		tunName := normalizeDarwinTunName(requested)
		tunDev, err := tun.CreateTUN(tunName, wgMeshEmbeddedMTU)
		if err != nil {
			return fmt.Errorf("darwin CreateTUN(%s): %w (must run as root/sudo on macOS)", tunName, err)
		}
		realName, err := tunDev.Name()
		if err != nil {
			_ = tunDev.Close()
			return fmt.Errorf("darwin utun Name(): %w", err)
		}
		if realName != "" && realName != requested {
			log.Printf("[wg-darwin] mapped requested interface %q -> %s", requested, realName)
			m.iface = realName
		}

		logLevel := device.LogLevelError
		if os.Getenv("WG_MESH_WG_VERBOSE") == "1" {
			logLevel = device.LogLevelVerbose
		}
		logger := device.NewLogger(logLevel, fmt.Sprintf("[wg-go %s] ", m.iface))
		dev := device.NewDevice(tunDev, conn.NewDefaultBind(), logger)

		m.backend.tunDev = tunDev
		m.backend.dev = dev
		m.ifaceCreated = true
	}

	if m.localIP.IsValid() && m.lastAppliedIP != m.localIP {
		if err := configureDarwinInterfaceIP(m.iface, m.lastAppliedIP, m.localIP, m.prefixBits, wgMeshEmbeddedMTU); err != nil {
			return err
		}
		m.lastAppliedIP = m.localIP
		m.backend.appliedRoute = netip.PrefixFrom(m.localIP, m.prefixBits).Masked().String()
	}
	return nil
}

//go:build windows

package wg

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

// simpleUDPEndpoint implements conn.Endpoint backed by netip.AddrPort.
type simpleUDPEndpoint struct {
	ap netip.AddrPort
}

func (e *simpleUDPEndpoint) ClearSrc()           {}
func (e *simpleUDPEndpoint) SrcToString() string { return "" }
func (e *simpleUDPEndpoint) DstToString() string { return e.ap.String() }
func (e *simpleUDPEndpoint) DstToBytes() []byte {
	b, _ := e.ap.MarshalBinary()
	return b
}
func (e *simpleUDPEndpoint) DstIP() netip.Addr { return e.ap.Addr() }
func (e *simpleUDPEndpoint) SrcIP() netip.Addr { return netip.Addr{} }

// simpleUDPBind implements wireguard-go's conn.Bind using Go stdlib net.UDPConn
// (WSARecvFrom / WSASendTo), avoiding both WinRingBind (RIO) RX stalls on Windows 11
// 24H2/25H2 and x/net/ipv4 WSASendMsg pointer errors in StdNetBind.
type simpleUDPBind struct {
	mu   sync.Mutex
	conn *net.UDPConn
}

func newSimpleUDPBind() conn.Bind {
	return &simpleUDPBind{}
}

func (b *simpleUDPBind) Open(uport uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conn != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: int(uport)})
	if err != nil {
		return nil, 0, err
	}
	_ = c.SetReadBuffer(4 * 1024 * 1024)
	_ = c.SetWriteBuffer(4 * 1024 * 1024)
	b.conn = c
	actualPort := uint16(c.LocalAddr().(*net.UDPAddr).Port)

	recvFn := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, ap, err := c.ReadFromUDPAddrPort(packets[0])
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return 0, net.ErrClosed
			}
			// Ignore ICMP Port Unreachable (WSAECONNRESET = 10054) on Windows UDP sockets!
			var errno syscall.Errno
			if errors.As(err, &errno) && errno == 10054 {
				sizes[0] = 0
				return 0, nil
			}
			return 0, err
		}
		sizes[0] = n
		eps[0] = &simpleUDPEndpoint{ap: netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())}
		return 1, nil
	}
	return []conn.ReceiveFunc{recvFn}, actualPort, nil
}

func (b *simpleUDPBind) Close() error {
	b.mu.Lock()
	c := b.conn
	b.conn = nil
	b.mu.Unlock()
	if c != nil {
		return c.Close()
	}
	return nil
}

func (b *simpleUDPBind) SetMark(mark uint32) error { return nil }

func (b *simpleUDPBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	b.mu.Lock()
	c := b.conn
	b.mu.Unlock()
	if c == nil {
		return net.ErrClosed
	}
	sep, ok := ep.(*simpleUDPEndpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	for _, buf := range bufs {
		if _, err := c.WriteToUDPAddrPort(buf, sep.ap); err != nil {
			return err
		}
	}
	return nil
}

func (b *simpleUDPBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return &simpleUDPEndpoint{ap: netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())}, nil
}

func (b *simpleUDPBind) BatchSize() int { return 1 }

var (
	modIPHlpAPI                     = windows.NewLazySystemDLL("iphlpapi.dll")
	procConvertInterfaceLuidToIndex = modIPHlpAPI.NewProc("ConvertInterfaceLuidToIndex")
)

type platformBackend struct {
	dev     *device.Device
	tunDev  tun.Device
	luid    uint64
	ifIndex uint32
}

func luidToIndex(luid uint64) (uint32, error) {
	var idx uint32
	r0, _, _ := procConvertInterfaceLuidToIndex.Call(
		uintptr(unsafe.Pointer(&luid)),
		uintptr(unsafe.Pointer(&idx)),
	)
	if r0 != 0 {
		return 0, syscall.Errno(r0)
	}
	return idx, nil
}

func runHiddenCmd(name string, args ...string) ([]byte, error) {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd.CombinedOutput()
}

func configureWindowsInterfaceIP(ifIndex uint32, ipStr string, prefixBits int, mtu int) error {
	idxStr := strconv.FormatUint(uint64(ifIndex), 10)
	maskStr := prefixBitsToIPv4Mask(prefixBits)

	// Configure static IPv4 address (replaces any stale IPv4 on this Wintun interface).
	out, err := runHiddenCmd(
		"netsh", "interface", "ipv4", "set", "address",
		"name="+idxStr,
		"source=static",
		"address="+ipStr,
		"mask="+maskStr,
		"store=active",
	)
	if err != nil {
		return fmt.Errorf("netsh set address idx=%s %s/%d: %w (%s)", idxStr, ipStr, prefixBits, err, strings.TrimSpace(string(out)))
	}

	// Set MTU to 1376 (16B WG-aligned with safe headroom for 1-layer WG + 5B raw relay header).
	_, _ = runHiddenCmd(
		"netsh", "interface", "ipv4", "set", "subinterface",
		idxStr,
		fmt.Sprintf("mtu=%d", mtu),
		"store=active",
	)
	return nil
}

func (m *Manager) ensureInterfaceLocked() error {
	if !m.ifaceCreated {
		tunDev, err := tun.CreateTUN(m.iface, wgMeshEmbeddedMTU)
		if err != nil {
			return fmt.Errorf("wintun CreateTUN(%s): %w (ensure wintun.dll is present and running as Administrator)", m.iface, err)
		}
		nativeTun, ok := tunDev.(*tun.NativeTun)
		if !ok {
			_ = tunDev.Close()
			return fmt.Errorf("wintun CreateTUN(%s): unexpected tun type %T", m.iface, tunDev)
		}
		luid := nativeTun.LUID()
		ifIndex, err := luidToIndex(luid)
		if err != nil {
			_ = tunDev.Close()
			return fmt.Errorf("ConvertInterfaceLuidToIndex(%s): %w", m.iface, err)
		}

		logLevel := device.LogLevelError
		if os.Getenv("WG_MESH_WG_VERBOSE") == "1" {
			logLevel = device.LogLevelVerbose
		}
		logger := device.NewLogger(logLevel, fmt.Sprintf("[wg-go %s] ", m.iface))
		// Use pure-stdlib simpleUDPBind to avoid both WinRingBind RIO RX stalls on Windows 11
		// and x/net/ipv4 WSASendMsg pointer errors in StdNetBind.
		dev := device.NewDevice(tunDev, newSimpleUDPBind(), logger)

		m.backend.tunDev = tunDev
		m.backend.dev = dev
		m.backend.luid = luid
		m.backend.ifIndex = ifIndex
		m.ifaceCreated = true
	}

	if m.localIP.IsValid() && m.lastAppliedIP != m.localIP {
		if err := configureWindowsInterfaceIP(m.backend.ifIndex, m.localIP.String(), m.prefixBits, wgMeshEmbeddedMTU); err != nil {
			return err
		}
		m.lastAppliedIP = m.localIP
	}
	return nil
}

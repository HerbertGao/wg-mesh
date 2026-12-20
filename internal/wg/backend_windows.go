//go:build windows

package wg

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/vincent-163/wg-mesh/internal/crypto"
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

const wgMeshWindowsMTU = 1376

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

// Close shuts down the embedded wireguard-go device and destroys its Wintun adapter cleanly.
func (m *Manager) Close() error {
	m.mu.Lock()
	dev := m.backend.dev
	m.backend.dev = nil
	m.backend.tunDev = nil
	m.ifaceCreated = false
	m.syncedOnce = false
	m.mu.Unlock()

	if dev != nil {
		dev.Close()
	}
	return nil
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

func prefixBitsToIPv4Mask(bits int) string {
	if bits < 0 || bits > 32 {
		bits = 24
	}
	mask := net.CIDRMask(bits, 32)
	return fmt.Sprintf("%d.%d.%d.%d", mask[0], mask[1], mask[2], mask[3])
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

func keyB64ToHex(b64 string) (string, error) {
	k, err := crypto.ParseKey(b64)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(k[:]), nil
}

func keyHexToB64(hexStr string) (string, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(hexStr))
	if err != nil || len(raw) != 32 {
		return "", fmt.Errorf("invalid hex key len=%d", len(raw))
	}
	var k crypto.Key
	copy(k[:], raw)
	return k.Base64(), nil
}

const zeroHexKey = "0000000000000000000000000000000000000000000000000000000000000000"

func (m *Manager) ensureInterfaceLocked() error {
	if !m.ifaceCreated {
		tunDev, err := tun.CreateTUN(m.iface, wgMeshWindowsMTU)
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
		if err := configureWindowsInterfaceIP(m.backend.ifIndex, m.localIP.String(), m.prefixBits, wgMeshWindowsMTU); err != nil {
			return err
		}
		m.lastAppliedIP = m.localIP
	}
	return nil
}

func parseListenPortFromIpcGet(uapi string) uint16 {
	sc := bufio.NewScanner(strings.NewReader(uapi))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "listen_port=") {
			p, err := strconv.ParseUint(strings.TrimPrefix(line, "listen_port="), 10, 16)
			if err == nil && p > 0 {
				return uint16(p)
			}
		}
	}
	return 0
}

// RotateListenPort rebinds the embedded wireguard-go device's UDP ListenPort to a fresh ephemeral port
// (`listen_port=0`) to immediately break stale upstream NAT conntrack entries after public IP changes.
func (m *Manager) RotateListenPort() (uint16, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	oldPort := m.listenPort
	if m.dryRun {
		var picked uint16
		for i := 0; i < 8; i++ {
			c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
			if err != nil {
				break
			}
			p := uint16(c.LocalAddr().(*net.UDPAddr).Port)
			_ = c.Close()
			if p != 0 && p != oldPort {
				picked = p
				break
			}
		}
		if picked == 0 {
			if oldPort == 65535 || oldPort == 0 {
				picked = 40000
			} else {
				picked = oldPort + 1
			}
		}
		m.listenPort = picked
		return picked, nil
	}

	if !m.ifaceCreated || m.backend.dev == nil {
		return oldPort, nil
	}
	if err := m.backend.dev.IpcSet("listen_port=0\n"); err != nil {
		return oldPort, fmt.Errorf("wireguard-go listen_port=0: %w", err)
	}
	uapiOut, err := m.backend.dev.IpcGet()
	if err != nil {
		return oldPort, fmt.Errorf("wireguard-go IpcGet after rotate: %w", err)
	}
	newPort := parseListenPortFromIpcGet(uapiOut)
	if newPort == 0 {
		return oldPort, fmt.Errorf("wireguard-go listen_port invalid after rotate")
	}
	m.listenPort = newPort
	return newPort, nil
}

// Sync writes wireguard.conf (WITHOUT ephemeral rotated WGPairPSK) and applies full/incremental
// in-memory UAPI updates directly to the embedded wireguard-go device (zero temporary PSK files).
func (m *Manager) Sync(peers []PeerSpec) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	sort.Slice(peers, func(i, j int) bool {
		return peers[i].AllowedIP < peers[j].AllowedIP
	})

	diskConf := m.renderConfig(peers, true, false)
	liveConf := m.renderConfig(peers, false, true)

	if m.ifaceCreated && m.syncedOnce && diskConf == m.lastDiskConf && liveConf == m.lastLiveConf {
		return nil
	}

	if diskConf != m.lastDiskConf {
		if err := writeFileAtomic0600(m.confPath, []byte(diskConf)); err != nil {
			return fmt.Errorf("write %s: %w", m.confPath, err)
		}
		m.lastDiskConf = diskConf
	}

	desired := make(map[string]PeerSpec, len(peers))
	for _, p := range peers {
		if norm, ok := m.normalizePeerSpec(p); ok {
			desired[norm.PublicKey] = norm
		}
	}

	if m.dryRun {
		m.lastLiveConf = liveConf
		m.appliedPeers = desired
		m.syncedOnce = true
		return nil
	}

	if err := m.ensureInterfaceLocked(); err != nil {
		return err
	}

	orderedKeys := make([]string, 0, len(desired))
	for pk := range desired {
		orderedKeys = append(orderedKeys, pk)
	}
	sort.Strings(orderedKeys)

	if !m.syncedOnce {
		var uapi strings.Builder
		fmt.Fprintf(&uapi, "private_key=%s\n", hex.EncodeToString(m.privateKey[:]))
		if m.listenPort > 0 {
			fmt.Fprintf(&uapi, "listen_port=%d\n", m.listenPort)
		}
		uapi.WriteString("replace_peers=true\n")
		for _, pk := range orderedKeys {
			spec := desired[pk]
			pkHex, err := keyB64ToHex(pk)
			if err != nil {
				continue
			}
			fmt.Fprintf(&uapi, "public_key=%s\n", pkHex)
			if spec.PresharedKey != "" {
				if pskHex, err := keyB64ToHex(spec.PresharedKey); err == nil {
					fmt.Fprintf(&uapi, "preshared_key=%s\n", pskHex)
				}
			}
			uapi.WriteString("replace_allowed_ips=true\n")
			fmt.Fprintf(&uapi, "allowed_ip=%s/32\n", spec.AllowedIP)
			if spec.Endpoint != "" {
				fmt.Fprintf(&uapi, "endpoint=%s\n", spec.Endpoint)
			}
			fmt.Fprintf(&uapi, "persistent_keepalive_interval=%d\n", spec.PersistentKeepalive)
		}

		if err := m.backend.dev.IpcSet(uapi.String()); err != nil {
			return fmt.Errorf("wireguard-go initial IpcSet(%s): %w", m.iface, err)
		}
		if err := m.backend.dev.Up(); err != nil {
			return fmt.Errorf("wireguard-go Up(%s): %w", m.iface, err)
		}
		if out, err := m.backend.dev.IpcGet(); err == nil {
			if actualPort := parseListenPortFromIpcGet(out); actualPort > 0 {
				m.listenPort = actualPort
			}
		}
		m.syncedOnce = true
		m.appliedPeers = desired
		m.lastLiveConf = liveConf
		return nil
	}

	if liveConf == m.lastLiveConf {
		return nil
	}

	// Steady-state incremental UAPI update: never touch unchanged peers or overwrite roamed endpoints.
	var uapi strings.Builder
	for pk := range m.appliedPeers {
		if _, keep := desired[pk]; !keep {
			if pkHex, err := keyB64ToHex(pk); err == nil {
				fmt.Fprintf(&uapi, "public_key=%s\nremove=true\n", pkHex)
			}
			delete(m.appliedPeers, pk)
		}
	}

	for _, pk := range orderedKeys {
		spec := desired[pk]
		prev, existed := m.appliedPeers[pk]

		var peerBuf strings.Builder
		changed := false

		if !existed || spec.AllowedIP != prev.AllowedIP {
			peerBuf.WriteString("replace_allowed_ips=true\n")
			fmt.Fprintf(&peerBuf, "allowed_ip=%s/32\n", spec.AllowedIP)
			changed = true
		}
		if !existed || spec.PersistentKeepalive != prev.PersistentKeepalive {
			fmt.Fprintf(&peerBuf, "persistent_keepalive_interval=%d\n", spec.PersistentKeepalive)
			changed = true
		}
		if spec.Endpoint != "" && (!existed || spec.Endpoint != prev.Endpoint) {
			fmt.Fprintf(&peerBuf, "endpoint=%s\n", spec.Endpoint)
			changed = true
		}
		if !existed || spec.PresharedKey != prev.PresharedKey {
			if spec.PresharedKey != "" {
				if pskHex, err := keyB64ToHex(spec.PresharedKey); err == nil {
					fmt.Fprintf(&peerBuf, "preshared_key=%s\n", pskHex)
				}
			} else {
				fmt.Fprintf(&peerBuf, "preshared_key=%s\n", zeroHexKey)
			}
			changed = true
		}

		if changed {
			pkHex, err := keyB64ToHex(pk)
			if err != nil {
				continue
			}
			fmt.Fprintf(&uapi, "public_key=%s\n", pkHex)
			uapi.WriteString(peerBuf.String())
		}
		m.appliedPeers[pk] = spec
	}

	if uapi.Len() > 0 {
		if err := m.backend.dev.IpcSet(uapi.String()); err != nil {
			return fmt.Errorf("wireguard-go incremental IpcSet(%s): %w", m.iface, err)
		}
	}
	m.lastLiveConf = liveConf
	return nil
}

// SetPeerEndpoint performs a fast, zero-downtime live endpoint switch via in-memory UAPI.
func (m *Manager) SetPeerEndpoint(pubKeyB64 string, endpoint string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.dryRun || endpoint == "" || !m.ifaceCreated || m.backend.dev == nil {
		return nil
	}
	pk, err := crypto.ParseKey(pubKeyB64)
	if err != nil {
		return fmt.Errorf("wg set invalid pubkey: %w", err)
	}
	cleanEP, ok := validateStrictEndpoint(endpoint)
	if !ok {
		return fmt.Errorf("%w: %q", ErrInvalidEndpoint, endpoint)
	}
	uapi := fmt.Sprintf("public_key=%s\nendpoint=%s\n", hex.EncodeToString(pk[:]), cleanEP)
	if err := m.backend.dev.IpcSet(uapi); err != nil {
		return fmt.Errorf("wireguard-go SetPeerEndpoint %s: %w", cleanEP, err)
	}
	if prev, exists := m.appliedPeers[pk.Base64()]; exists {
		prev.Endpoint = cleanEP
		m.appliedPeers[pk.Base64()] = prev
	}
	return nil
}

// ShowStats inspects live WireGuard handshake age and byte counters directly via wireguard-go IpcGet.
func (m *Manager) ShowStats() (map[string]PeerRuntimeStats, error) {
	m.mu.Lock()
	dry := m.dryRun
	dev := m.backend.dev
	m.mu.Unlock()

	res := make(map[string]PeerRuntimeStats)
	if dry || dev == nil {
		return res, nil
	}
	uapiOut, err := dev.IpcGet()
	if err != nil {
		return res, err
	}

	var cur *PeerRuntimeStats
	var curHsSec int64
	flush := func() {
		if cur != nil && cur.PublicKey != "" {
			if curHsSec > 0 {
				cur.LatestHandshake = time.Unix(curHsSec, 0)
			}
			res[cur.PublicKey] = *cur
		}
		cur = nil
		curHsSec = 0
	}

	sc := bufio.NewScanner(strings.NewReader(uapiOut))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k {
		case "public_key":
			flush()
			if b64, err := keyHexToB64(v); err == nil {
				cur = &PeerRuntimeStats{PublicKey: b64}
			}
		case "endpoint":
			if cur != nil {
				cur.Endpoint = v
			}
		case "last_handshake_time_sec":
			if cur != nil {
				curHsSec, _ = strconv.ParseInt(v, 10, 64)
			}
		case "rx_bytes":
			if cur != nil {
				cur.RxBytes, _ = strconv.ParseUint(v, 10, 64)
			}
		case "tx_bytes":
			if cur != nil {
				cur.TxBytes, _ = strconv.ParseUint(v, 10, 64)
			}
		}
	}
	flush()
	return res, nil
}

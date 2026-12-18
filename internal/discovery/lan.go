package discovery

import (
	"bytes"
	"context"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	DefaultLANMulticastGroup = "239.255.77.77"
	DefaultLANDiscoveryPort  = 51899

	lanBeaconSize = 30 // [4B magic "WML1"][8B infoHash[:8]][2B ctrlPort BE][16B MAC1]
)

var (
	lanBeaconMagic  = [4]byte{'W', 'M', 'L', '1'}
	lanBeaconDomain = []byte("wg-mesh-lan-beacon-v1")
)

// LANBeacon provides sub-second PSK-authenticated LAN peer discovery over IPv4 multicast
// (239.255.77.77:<port>) and directed subnet broadcast.
//
// Security properties:
//   - Zero plaintext leakage of public keys, hostnames, or mesh IPs.
//   - Constant-time SHA-512 MAC1 keyed by MAC1Key (derived from master PSK + subnet) rejects
//     all unauthenticated LAN packets before invoking onPeer.
//   - SO_REUSEADDR + SO_REUSEPORT lets multiple wg-mesh planes on the same host share the beacon port.
type LANBeacon struct {
	mac1Key       [32]byte
	infoHash      [20]byte
	infoHashFn    InfoHashProvider
	controlPort   uint16
	beaconPort    uint16
	multicastAddr *net.UDPAddr
	isValidLANIP  func(net.IP) bool
	onPeer        PeerCallback

	mu            sync.Mutex
	healthyFn     func() bool
	discoveredCnt int
}

// NewLANBeacon creates a LAN discovery beacon bound to multicast/broadcast port beaconPort.
func NewLANBeacon(
	mac1Key [32]byte,
	infoHash [20]byte,
	controlPort uint16,
	beaconPort uint16,
	isValidLANIP func(net.IP) bool,
	onPeer PeerCallback,
) *LANBeacon {
	if beaconPort == 0 {
		beaconPort = DefaultLANDiscoveryPort
	}
	return &LANBeacon{
		mac1Key:       mac1Key,
		infoHash:      infoHash,
		controlPort:   controlPort,
		beaconPort:    beaconPort,
		multicastAddr: &net.UDPAddr{IP: net.ParseIP(DefaultLANMulticastGroup), Port: int(beaconPort)},
		isValidLANIP:  isValidLANIP,
		onPeer:        onPeer,
	}
}

func (b *LANBeacon) SetInfoHashProvider(fn InfoHashProvider) {
	b.mu.Lock()
	b.infoHashFn = fn
	b.mu.Unlock()
}

// SetControlPort updates the UDP control port advertised in WML1 LAN beacons
// (e.g., after an automatic NAT conntrack blackhole socket rebind).
func (b *LANBeacon) SetControlPort(port uint16) {
	if port == 0 {
		return
	}
	b.mu.Lock()
	b.controlPort = port
	b.mu.Unlock()
}

func (b *LANBeacon) currentControlPort() uint16 {
	b.mu.Lock()
	p := b.controlPort
	b.mu.Unlock()
	return p
}

// SetHealthyCheck registers an optional mesh-health callback used to relax beacon frequency
// when all known peers are already connected and healthy.
func (b *LANBeacon) SetHealthyCheck(fn func() bool) {
	b.mu.Lock()
	b.healthyFn = fn
	b.mu.Unlock()
}

func (b *LANBeacon) currentInfoHashWindow() InfoHashWindow {
	b.mu.Lock()
	fn := b.infoHashFn
	staticIH := b.infoHash
	b.mu.Unlock()
	if fn != nil {
		return fn()
	}
	return InfoHashWindow{
		Primary:  staticIH,
		Accepted: [][20]byte{staticIH},
	}
}

func (b *LANBeacon) isMeshHealthy() bool {
	b.mu.Lock()
	fn := b.healthyFn
	b.mu.Unlock()
	return fn != nil && fn()
}

// BuildPacket builds a 30-byte MAC1-authenticated LAN discovery beacon for the given InfoHash.
func (b *LANBeacon) BuildPacket(ih [20]byte) [lanBeaconSize]byte {
	var pkt [lanBeaconSize]byte
	copy(pkt[0:4], lanBeaconMagic[:])
	copy(pkt[4:12], ih[:8])
	binary.BigEndian.PutUint16(pkt[12:14], b.currentControlPort())
	mac := computeLANBeaconMAC(b.mac1Key, pkt[:14])
	copy(pkt[14:30], mac[:])
	return pkt
}

// ParsePacket validates a 30-byte LAN beacon's magic, constant-time MAC1, and active InfoHash window.
// Returns the authenticated sender control port on success.
func (b *LANBeacon) ParsePacket(pkt []byte) (uint16, bool) {
	if len(pkt) != lanBeaconSize {
		return 0, false
	}
	if !bytes.Equal(pkt[0:4], lanBeaconMagic[:]) {
		return 0, false
	}
	expectedMAC := computeLANBeaconMAC(b.mac1Key, pkt[:14])
	if subtle.ConstantTimeCompare(pkt[14:30], expectedMAC[:]) != 1 {
		return 0, false
	}
	ctrlPort := binary.BigEndian.Uint16(pkt[12:14])
	if ctrlPort == 0 {
		return 0, false
	}
	w := b.currentInfoHashWindow()
	matched := bytes.Equal(pkt[4:12], w.Primary[:8])
	if !matched && w.HasSecondary {
		matched = bytes.Equal(pkt[4:12], w.Secondary[:8])
	}
	if !matched {
		for _, acc := range w.Accepted {
			if bytes.Equal(pkt[4:12], acc[:8]) {
				matched = true
				break
			}
		}
	}
	if !matched {
		return 0, false
	}
	return ctrlPort, true
}

func computeLANBeaconMAC(mac1Key [32]byte, header []byte) [16]byte {
	h := sha512.New()
	h.Write(lanBeaconDomain)
	h.Write(mac1Key[:])
	h.Write(header)
	sum := h.Sum(nil)
	var out [16]byte
	copy(out[:], sum[:16])
	return out
}

func (b *LANBeacon) isLANIPAllowed(ip net.IP) bool {
	if ip == nil {
		return false
	}
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	if b.isValidLANIP != nil {
		return b.isValidLANIP(v4)
	}
	addr, ok := netip.AddrFromSlice(v4)
	return ok && addr.Is4() && addr.IsPrivate()
}

func (b *LANBeacon) listenSocket(ctx context.Context) (*net.UDPConn, error) {
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
				_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
				_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_BROADCAST, 1)
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
	pc, err := lc.ListenPacket(ctx, "udp4", fmt.Sprintf("0.0.0.0:%d", b.beaconPort))
	if err != nil {
		return nil, err
	}
	conn, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return nil, fmt.Errorf("unexpected packet conn type")
	}
	b.joinMulticastOnLANInterfaces(conn)
	return conn, nil
}

func (b *LANBeacon) joinMulticastOnLANInterfaces(conn *net.UDPConn) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return
	}
	group4 := b.multicastAddr.IP.To4()
	if group4 == nil {
		return
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return
	}
	joinedAny := false
	_ = raw.Control(func(fd uintptr) {
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MULTICAST_LOOP, 0)
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MULTICAST_TTL, 1)
		for _, ifi := range ifaces {
			if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagLoopback != 0 || ifi.Flags&net.FlagPointToPoint != 0 {
				continue
			}
			if isIgnoredBeaconInterface(ifi.Name) {
				continue
			}
			addrs, err := ifi.Addrs()
			if err != nil {
				continue
			}
			for _, a := range addrs {
				ipNet, ok := a.(*net.IPNet)
				if !ok || ipNet.IP == nil {
					continue
				}
				v4 := ipNet.IP.To4()
				if v4 == nil || !b.isLANIPAllowed(v4) {
					continue
				}
				mreq := &unix.IPMreqn{
					Ifindex: int32(ifi.Index),
				}
				copy(mreq.Multiaddr[:], group4)
				copy(mreq.Address[:], v4)
				if err := unix.SetsockoptIPMreqn(int(fd), unix.IPPROTO_IP, unix.IP_ADD_MEMBERSHIP, mreq); err == nil {
					joinedAny = true
				}
				break
			}
		}
		if !joinedAny {
			mreq := &unix.IPMreq{}
			copy(mreq.Multiaddr[:], group4)
			_ = unix.SetsockoptIPMreq(int(fd), unix.IPPROTO_IP, unix.IP_ADD_MEMBERSHIP, mreq)
		}
	})
}

func (b *LANBeacon) sendOnce(conn *net.UDPConn) {
	if conn == nil {
		return
	}
	w := b.currentInfoHashWindow()
	pkt := b.BuildPacket(w.Primary)
	targets := b.beaconTargets()
	for _, dst := range targets {
		_, _ = conn.WriteToUDP(pkt[:], dst)
	}
	if w.HasSecondary && w.Secondary != w.Primary {
		pkt2 := b.BuildPacket(w.Secondary)
		for _, dst := range targets {
			_, _ = conn.WriteToUDP(pkt2[:], dst)
		}
	}
}

func (b *LANBeacon) beaconTargets() []*net.UDPAddr {
	seen := make(map[string]struct{})
	var out []*net.UDPAddr
	add := func(ip net.IP) {
		v4 := ip.To4()
		if v4 == nil {
			return
		}
		s := v4.String()
		if _, dup := seen[s]; dup {
			return
		}
		seen[s] = struct{}{}
		out = append(out, &net.UDPAddr{IP: append(net.IP(nil), v4...), Port: int(b.beaconPort)})
	}
	add(b.multicastAddr.IP)
	ifaces, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, ifi := range ifaces {
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagLoopback != 0 || ifi.Flags&net.FlagPointToPoint != 0 {
			continue
		}
		if ifi.Flags&net.FlagBroadcast == 0 || isIgnoredBeaconInterface(ifi.Name) {
			continue
		}
		addrs, err := ifi.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil || len(ipNet.Mask) != 4 {
				continue
			}
			v4 := ipNet.IP.To4()
			if v4 == nil || !b.isLANIPAllowed(v4) {
				continue
			}
			bcast := net.IPv4(
				v4[0]|^ipNet.Mask[0],
				v4[1]|^ipNet.Mask[1],
				v4[2]|^ipNet.Mask[2],
				v4[3]|^ipNet.Mask[3],
			)
			add(bcast)
		}
	}
	return out
}

func (b *LANBeacon) HandlePacket(src *net.UDPAddr, data []byte) bool {
	if src == nil || !b.isLANIPAllowed(src.IP) {
		return false
	}
	ctrlPort, ok := b.ParsePacket(data)
	if !ok {
		return false
	}
	v4 := src.IP.To4()
	if v4 == nil {
		return false
	}
	addr, ok := netip.AddrFromSlice(v4)
	if !ok {
		return false
	}
	ap := netip.AddrPortFrom(addr, ctrlPort)
	b.mu.Lock()
	b.discoveredCnt++
	b.mu.Unlock()
	if b.onPeer != nil {
		b.onPeer(ap, "lan-beacon")
	}
	return true
}

// Run starts the LAN multicast/broadcast listener and periodic beacon transmitter.
func (b *LANBeacon) Run(ctx context.Context) {
	conn, err := b.listenSocket(ctx)
	if err != nil {
		log.Printf("[lan-beacon] disabled (bind :%d failed: %v)", b.beaconPort, err)
		return
	}
	defer conn.Close()

	// Reader goroutine
	go func() {
		buf := make([]byte, 256)
		for {
			n, src, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n == lanBeaconSize {
				b.HandlePacket(src, buf[:n])
			}
		}
	}()

	// Fast initial startup burst for sub-second LAN convergence
	for _, d := range []time.Duration{200 * time.Millisecond, 2 * time.Second, 5 * time.Second} {
		select {
		case <-ctx.Done():
			return
		case <-time.After(d):
			b.sendOnce(conn)
		}
	}

	lastSend := time.Now()
	lastRejoin := time.Now()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			now := time.Now()
			// Periodically rejoin multicast groups in case Wi-Fi/NIC interfaces changed.
			if now.Sub(lastRejoin) >= 60*time.Second {
				b.joinMulticastOnLANInterfaces(conn)
				lastRejoin = now
			}
			intv := 15 * time.Second
			if b.isMeshHealthy() {
				intv = 60 * time.Second
			}
			if now.Sub(lastSend) >= intv {
				b.sendOnce(conn)
				lastSend = now
			}
		}
	}
}

func isIgnoredBeaconInterface(name string) bool {
	low := strings.ToLower(name)
	for _, pfx := range []string{
		"lo", "wg", "tun", "tap", "docker", "br-", "veth", "ve-", "virbr", "nsu",
		"cni", "flannel", "tailscale", "zt", "utun", "dummy", "ifb", "rmnet",
	} {
		if strings.HasPrefix(low, pfx) {
			return true
		}
	}
	return false
}

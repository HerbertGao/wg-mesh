package mesh

import (
	"fmt"
	"net"
	"sync"
	"sync/atomic"

	"github.com/vincent-163/wg-mesh/internal/crypto"
)

// RelayProxyManager maintains per-peer local loopback UDP sockets (<loopbackIP>:<port>)
// that seamlessly bridge kernel WireGuard traffic over authenticated single-layer mux/relay peers.
//
// Security invariant: inbound loopback datagrams are ONLY accepted from loopback IPs matching the exact
// configured local WireGuard port (<localWGPort>), and outbound injections are ALWAYS sent strictly
// to <loopbackIP>:<localWGPort> so unprivileged local processes cannot hijack or inject traffic.
type RelayProxyManager struct {
	loopbackIP  net.IP // 127.0.0.1 normally, or 127.0.0.2 on WSL2 mirrored to bypass table 127 / loopback0
	localWGAddr atomic.Pointer[net.UDPAddr]
	onOutbound  func(destPub crypto.Key, wgPacket []byte)

	mu      sync.RWMutex
	proxies map[crypto.Key]*peerRelayProxy
	closed  bool

	TxPackets            atomic.Uint64
	RxPackets            atomic.Uint64
	TxBytes              atomic.Uint64
	RxBytes              atomic.Uint64
	DroppedInvalidSource atomic.Uint64
}

type peerRelayProxy struct {
	peerPub   crypto.Key
	conn      *net.UDPConn
	localAddr string // "127.0.0.1:<port>"
	closed    atomic.Bool
}

func NewRelayProxyManager(localWGPort uint16, onOutbound func(destPub crypto.Key, wgPacket []byte)) *RelayProxyManager {
	return NewRelayProxyManagerWithIP(localWGPort, nil, onOutbound)
}

// NewRelayProxyManagerWithIP creates a RelayProxyManager bound to a specific IPv4 loopback address
// (e.g. 127.0.0.2 on WSL2 mirrored hosts so local UDP traffic stays on Linux `lo` instead of `loopback0`).
func NewRelayProxyManagerWithIP(localWGPort uint16, loopbackIP net.IP, onOutbound func(destPub crypto.Key, wgPacket []byte)) *RelayProxyManager {
	ip4 := loopbackIP.To4()
	if ip4 == nil || !ip4.IsLoopback() {
		ip4 = net.IPv4(127, 0, 0, 1).To4()
	} else {
		cp := make(net.IP, net.IPv4len)
		copy(cp, ip4)
		ip4 = cp
	}
	m := &RelayProxyManager{
		loopbackIP: ip4,
		onOutbound: onOutbound,
		proxies:    make(map[crypto.Key]*peerRelayProxy),
	}
	m.localWGAddr.Store(&net.UDPAddr{IP: ip4, Port: int(localWGPort)})
	return m
}

// LoopbackIP returns the IPv4 loopback address used for local WireGuard proxy sockets.
func (m *RelayProxyManager) LoopbackIP() string {
	if m == nil || len(m.loopbackIP) == 0 {
		return "127.0.0.1"
	}
	return m.loopbackIP.String()
}

// SetLocalWGPort atomically updates the pinned local WireGuard loopback port
// (e.g., after kernel WireGuard ListenPort rotation on public egress IP drift).
func (m *RelayProxyManager) SetLocalWGPort(port uint16) {
	if port == 0 {
		return
	}
	m.localWGAddr.Store(&net.UDPAddr{IP: m.loopbackIP, Port: int(port)})
}

// LocalWGPort returns the currently pinned local WireGuard loopback port.
func (m *RelayProxyManager) LocalWGPort() uint16 {
	if a := m.localWGAddr.Load(); a != nil && a.Port > 0 {
		return uint16(a.Port)
	}
	return 0
}

// GetOrCreate returns the local loopback endpoint ("127.0.0.1:<port>") dedicated to peerPub.
func (m *RelayProxyManager) GetOrCreate(peerPub crypto.Key) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return "", fmt.Errorf("relay proxy manager closed")
	}
	if p, ok := m.proxies[peerPub]; ok {
		return p.localAddr, nil
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: m.loopbackIP, Port: 0})
	if err != nil {
		return "", fmt.Errorf("listen local relay proxy: %w", err)
	}
	_ = conn.SetReadBuffer(4 * 1024 * 1024)
	_ = conn.SetWriteBuffer(4 * 1024 * 1024)
	la := conn.LocalAddr().(*net.UDPAddr)
	p := &peerRelayProxy{
		peerPub:   peerPub,
		conn:      conn,
		localAddr: fmt.Sprintf("%s:%d", m.loopbackIP.String(), la.Port),
	}
	m.proxies[peerPub] = p
	go m.readLoop(p)
	return p.localAddr, nil
}

func (m *RelayProxyManager) readLoop(p *peerRelayProxy) {
	buf := make([]byte, 65535)
	for {
		n, src, err := p.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if n == 0 || p.closed.Load() {
			continue
		}
		// Strictly enforce loopback IP AND exact local WireGuard listen port!
		// Never allow arbitrary local ports to send or overwrite the target wgAddr.
		localWG := m.localWGAddr.Load()
		if src == nil || !src.IP.IsLoopback() || localWG == nil || localWG.Port == 0 || src.Port != localWG.Port {
			m.DroppedInvalidSource.Add(1)
			continue
		}
		m.TxPackets.Add(1)
		m.TxBytes.Add(uint64(n))
		if m.onOutbound != nil {
			// Pass buf[:n] directly without per-packet heap allocation; onOutbound writes synchronously.
			m.onOutbound(p.peerPub, buf[:n])
		}
	}
}

// InjectFromRelay delivers a raw WireGuard UDP datagram from srcPub into the fixed local kernel WireGuard port,
// originating from srcPub's dedicated loopback proxy socket so kernel WireGuard learns the return address.
func (m *RelayProxyManager) InjectFromRelay(srcPub crypto.Key, wgPacket []byte) error {
	m.mu.RLock()
	p := m.proxies[srcPub]
	closed := m.closed
	m.mu.RUnlock()
	if closed {
		return fmt.Errorf("relay proxy manager closed")
	}
	if p == nil {
		if _, err := m.GetOrCreate(srcPub); err != nil {
			return err
		}
		m.mu.RLock()
		p = m.proxies[srcPub]
		m.mu.RUnlock()
	}
	if p == nil || p.closed.Load() {
		return fmt.Errorf("proxy closed")
	}
	target := m.localWGAddr.Load()
	if target == nil || target.Port == 0 {
		return nil
	}
	_, err := p.conn.WriteToUDP(wgPacket, target)
	if err == nil {
		m.RxPackets.Add(1)
		m.RxBytes.Add(uint64(len(wgPacket)))
	}
	return err
}

func (m *RelayProxyManager) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	for _, p := range m.proxies {
		p.closed.Store(true)
		_ = p.conn.Close()
	}
	m.proxies = make(map[crypto.Key]*peerRelayProxy)
}

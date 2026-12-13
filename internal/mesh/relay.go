package mesh

import (
	"fmt"
	"net"
	"sync"
	"sync/atomic"

	"github.com/vincent-163/wg-mesh/internal/crypto"
)

// RelayProxyManager maintains per-peer local loopback UDP sockets (127.0.0.1:<port>)
// that seamlessly bridge kernel WireGuard traffic over Noise-authenticated relay peers.
//
// Outbound flow (Node B -> Node C via Relay A):
//   kernel wg (B) --UDP--> 127.0.0.1:proxyPortForC --Noise RelayWGForward--> Relay A --Noise RelayWGDeliver--> Node C
//
// Inbound flow (Node C receiving relayed WG datagram from B via Relay A):
//   Node C RelayProxyManager injects raw WG packet FROM 127.0.0.1:proxyPortForB --UDP--> 127.0.0.1:C_wg_port (kernel wg)
//   kernel wg (C) replies directly to 127.0.0.1:proxyPortForB -> automatically relayed back to B!
type RelayProxyManager struct {
	localWGAddr *net.UDPAddr
	onOutbound  func(destPub crypto.Key, wgPacket []byte)

	mu      sync.Mutex
	proxies map[crypto.Key]*peerRelayProxy
	closed  bool

	TxPackets atomic.Uint64
	RxPackets atomic.Uint64
	TxBytes   atomic.Uint64
	RxBytes   atomic.Uint64
}

type peerRelayProxy struct {
	peerPub   crypto.Key
	conn      *net.UDPConn
	localAddr string // "127.0.0.1:<port>"
	wgAddr    *net.UDPAddr
	wgAddrMu  sync.RWMutex
	closed    atomic.Bool
}

func NewRelayProxyManager(localWGPort uint16, onOutbound func(destPub crypto.Key, wgPacket []byte)) *RelayProxyManager {
	return &RelayProxyManager{
		localWGAddr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(localWGPort)},
		onOutbound:  onOutbound,
		proxies:     make(map[crypto.Key]*peerRelayProxy),
	}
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
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return "", fmt.Errorf("listen local relay proxy: %w", err)
	}
	_ = conn.SetReadBuffer(4 * 1024 * 1024)
	_ = conn.SetWriteBuffer(4 * 1024 * 1024)
	la := conn.LocalAddr().(*net.UDPAddr)
	p := &peerRelayProxy{
		peerPub:   peerPub,
		conn:      conn,
		localAddr: fmt.Sprintf("127.0.0.1:%d", la.Port),
		wgAddr:    m.localWGAddr,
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
		// Remember actual kernel WireGuard source port if it differs from default
		if src != nil && src.IP.IsLoopback() && src.Port > 0 {
			p.wgAddrMu.Lock()
			p.wgAddr = src
			p.wgAddrMu.Unlock()
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		m.TxPackets.Add(1)
		m.TxBytes.Add(uint64(n))
		if m.onOutbound != nil {
			m.onOutbound(p.peerPub, pkt)
		}
	}
}

// InjectFromRelay delivers a raw WireGuard UDP datagram from srcPub into the local kernel WireGuard port,
// originating from srcPub's dedicated loopback proxy socket so kernel WireGuard learns the return address.
func (m *RelayProxyManager) InjectFromRelay(srcPub crypto.Key, wgPacket []byte) error {
	if _, err := m.GetOrCreate(srcPub); err != nil {
		return err
	}
	m.mu.Lock()
	p := m.proxies[srcPub]
	m.mu.Unlock()
	if p == nil || p.closed.Load() {
		return fmt.Errorf("proxy closed")
	}
	p.wgAddrMu.RLock()
	target := p.wgAddr
	p.wgAddrMu.RUnlock()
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

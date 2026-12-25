package mesh

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	stdtls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vincent-163/wg-mesh/internal/crypto"
)

// peerPQRelayLinkLocked reports PQ-1RTT and rendered link mode for a registered peer IP.
// Caller must hold e.mu.
func peerPQRelayLinkLocked(e *Engine, peerIP string) (pq1rtt bool, linkMode string) {
	for _, ps := range e.peers {
		if ps == nil || ps.ip != peerIP {
			continue
		}
		pq1rtt = (ps.directSession != nil && ps.directSession.sess != nil && ps.directSession.sess.IsPQFull) ||
			(ps.relayedSession != nil && ps.relayedSession.sess != nil && ps.relayedSession.sess.IsPQFull)
		linkMode = ps.linkMode
		if ps.linkMode == "relay" && !ps.activeRelay.IsZero() {
			path := ps.activeRelayPath
			if len(path) == 0 {
				path = []crypto.Key{ps.activeRelay}
			}
			prefix := "relay:"
			if rps := e.peers[path[0]]; rps != nil && rps.directSession != nil && rps.directSession.tlsChannelID != "" {
				prefix = "relay-tls:"
			}
			linkMode = prefix + formatRelayPathShort(path)
		}
		return pq1rtt, linkMode
	}
	return false, ""
}

func startTestFallbackHTTPS(t *testing.T, sentinel string) (string, func()) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "fallback.example.test"},
		DNSNames:              []string{"fallback.example.test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := stdtls.Listen("tcp", "127.0.0.1:0", &stdtls.Config{
		MinVersion:   stdtls.VersionTLS13,
		NextProtos:   []string{"h2", "http/1.1"},
		Certificates: []stdtls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				buf := make([]byte, 512)
				_, _ = conn.Read(buf)
				_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + sentinel))
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func TestTLSRealityDirectEndToEndPQAndDataPlane(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	fallbackAddr, closeFallback := startTestFallbackHTTPS(t, "REAL_SITE_OK_E2E")
	defer closeFallback()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Node A: public node listening on REALITY-PSK TLS
	dirA := t.TempDir()
	engA, err := NewEngine(Config{
		PSK:                   psk,
		Subnet:                "192.168.38.0/24",
		StateDir:              dirA,
		Hostname:              "tls-server-a",
		ControlPort:           0,
		WGPort:                53820,
		PinnedIP:              "192.168.38.1",
		DryRunWG:              true,
		EnableDHT:             false,
		EnableTracker:         false,
		EnableLANDiscovery:    false,
		ExcludeLANSubnets:     []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"},
		AllowPrivateDiscovery: true,
		LinkProbeIntv:         400 * time.Millisecond,
		TLSListenAddr:         "127.0.0.1:0",
		TLSDestAddr:           fallbackAddr,
		TLSSNI:                "fallback.example.test",
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = engA.Run(ctx) }()

	// Wait for Node A TLS listener to bind
	var tlsPort uint16
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if p := engA.ActualTLSListenPort(); p > 0 {
			tlsPort = p
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if tlsPort == 0 {
		t.Fatal("Node A TLS listener did not bind")
	}

	// Node B: restricted client bootstrapping ONLY via tls://127.0.0.1:<tlsPort>?sni=...
	dirB := t.TempDir()
	engB, err := NewEngine(Config{
		PSK:                   psk,
		Subnet:                "192.168.38.0/24",
		StateDir:              dirB,
		Hostname:              "tls-client-b",
		ControlPort:           0,
		WGPort:                53821,
		PinnedIP:              "192.168.38.2",
		DryRunWG:              true,
		EnableDHT:             false,
		EnableTracker:         false,
		EnableLANDiscovery:    false,
		ExcludeLANSubnets:     []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"},
		AllowPrivateDiscovery: true,
		PreferTLSWAN:          true,
		LinkProbeIntv:         400 * time.Millisecond,
		BootstrapPeers:        []string{fmt.Sprintf("tls://127.0.0.1:%d?sni=fallback.example.test", tlsPort)},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = engB.Run(ctx) }()

	// Wait for full PQ-1RTT auth + direct-tls link mode on both nodes!
	waitDeadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(waitDeadline) {
		stA := engA.Status()
		stB := engB.Status()
		aOK, bOK := false, false
		for _, p := range stA.Peers {
			if p.IP == "192.168.38.2" && p.PQState == "pq-1rtt" && p.LinkMode == "direct-tls" {
				aOK = true
			}
		}
		for _, p := range stB.Peers {
			if p.IP == "192.168.38.1" && p.PQState == "pq-1rtt" && p.LinkMode == "direct-tls" {
				bOK = true
			}
		}
		if aOK && bOK {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}

	stA := engA.Status()
	stB := engB.Status()
	if !stA.TLSListening || stA.TLSAcceptedConns == 0 {
		t.Fatalf("expected Node A TLS listening with accepted conns, got: %+v", stA)
	}
	if len(stB.Peers) != 1 || stB.Peers[0].LinkMode != "direct-tls" || stB.Peers[0].PQState != "pq-1rtt" {
		t.Fatalf("expected Node B peer in direct-tls + pq-1rtt, got: %+v", stB.Peers)
	}

	// Verify WireGuard data-plane injection over direct-tls (0x0A over TLS data lane)!
	rxBeforeA := engA.relays.RxPackets.Load()
	fakeWG := make([]byte, 148)
	fakeWG[0] = 1 // WireGuard Handshake Initiation
	engB.onLocalWGToRelay(engA.PublicKey(), fakeWG)

	dpDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(dpDeadline) {
		if engA.relays.RxPackets.Load() > rxBeforeA {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if engA.relays.RxPackets.Load() <= rxBeforeA {
		t.Fatalf("expected Node A to receive WireGuard packet over direct-tls (before=%d after=%d)", rxBeforeA, engA.relays.RxPackets.Load())
	}

	// Verify active probe against Node A's TLS port gets byte-exact transparent fallback!
	probeConn, err := stdtls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", fmt.Sprintf("127.0.0.1:%d", tlsPort), &stdtls.Config{
		ServerName:         "fallback.example.test",
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("active probe failed: %v", err)
	}
	_, _ = probeConn.Write([]byte("GET / HTTP/1.1\r\nHost: fallback.example.test\r\n\r\n"))
	body, _ := io.ReadAll(probeConn)
	_ = probeConn.Close()
	if !bytes.Contains(body, []byte("REAL_SITE_OK_E2E")) {
		t.Fatalf("active probe did not receive fallback content, got: %q", string(body))
	}
	if engA.Status().TLSFallbackConns == 0 {
		t.Fatal("expected TLSFallbackConns > 0 after active probe")
	}
}

func TestTLSRealityHeterogeneousRelayTLSToUDP(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	fallbackAddr, closeFallback := startTestFallbackHTTPS(t, "HETERO_FALLBACK_OK")
	defer closeFallback()

	ctx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		time.Sleep(300 * time.Millisecond)
	}()

	// Relay R: accepts both REALITY-PSK TLS (for restricted Node A) and native UDP (for overseas Node B)
	engR, err := NewEngine(Config{
		PSK:                   psk,
		Subnet:                "192.168.38.0/24",
		StateDir:              t.TempDir(),
		Hostname:              "relay-r",
		ControlPort:           0,
		WGPort:                54820,
		PinnedIP:              "192.168.38.1",
		DryRunWG:              true,
		AllowRelay:            true,
		EnableDHT:             false,
		EnableTracker:         false,
		EnableLANDiscovery:    false,
		ExcludeLANSubnets:     []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"},
		AllowPrivateDiscovery: true,
		LinkProbeIntv:         time.Hour,
		TLSListenAddr:         "127.0.0.1:0",
		TLSDestAddr:           fallbackAddr,
		TLSSNI:                "fallback.example.test",
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = engR.Run(ctx) }()

	var rUDPPort, rTLSPort uint16
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		rUDPPort = engR.ActualControlPort()
		rTLSPort = engR.ActualTLSListenPort()
		if rUDPPort > 0 && rTLSPort > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if rUDPPort == 0 || rTLSPort == 0 {
		t.Fatalf("Relay R failed to bind ports (udp=%d tls=%d)", rUDPPort, rTLSPort)
	}

	// Node B: overseas peer connected to Relay R over native UDP only (DisableDirect prevents direct to A)
	engB, err := NewEngine(Config{
		PSK:                   psk,
		Subnet:                "192.168.38.0/24",
		StateDir:              t.TempDir(),
		Hostname:              "overseas-b",
		ControlPort:           0,
		WGPort:                54822,
		PinnedIP:              "192.168.38.3",
		DryRunWG:              true,
		DisableDirect:         true,
		EnableDHT:             false,
		EnableTracker:         false,
		EnableLANDiscovery:    false,
		ExcludeLANSubnets:     []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"},
		AllowPrivateDiscovery: true,
		LinkProbeIntv:         time.Hour,
		BootstrapPeers:        []string{fmt.Sprintf("127.0.0.1:%d", rUDPPort)},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = engB.Run(ctx) }()

	// Node A: UDP-blocked client connected ONLY to Relay R over REALITY-PSK TLS!
	engA, err := NewEngine(Config{
		PSK:                   psk,
		Subnet:                "192.168.38.0/24",
		StateDir:              t.TempDir(),
		Hostname:              "restricted-a",
		ControlPort:           0,
		WGPort:                54821,
		PinnedIP:              "192.168.38.2",
		DryRunWG:              true,
		DisableDirect:         true,
		PreferTLSWAN:          true,
		EnableDHT:             false,
		EnableTracker:         false,
		EnableLANDiscovery:    false,
		ExcludeLANSubnets:     []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"},
		AllowPrivateDiscovery: true,
		LinkProbeIntv:         time.Hour,
		BootstrapPeers:        []string{fmt.Sprintf("tls://127.0.0.1:%d?sni=fallback.example.test", rTLSPort)},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = engA.Run(ctx) }()

	handshakeWait := 40 * time.Second
	if runtime.GOOS == "windows" {
		handshakeWait = 90 * time.Second
	}

	// Wait for A <-> B end-to-end PQ-1RTT over heterogeneous Relay R (A--TLS-->R--UDP-->B)!
	var aSeesBMode string
	waitUntil(t, handshakeWait, "heterogeneous relay PQ-1RTT A(TLS)<->B(UDP)", func() bool {
		engA.mu.Lock()
		aPQ, aMode := peerPQRelayLinkLocked(engA, "192.168.38.3")
		engA.mu.Unlock()
		engB.mu.Lock()
		bPQ, bMode := peerPQRelayLinkLocked(engB, "192.168.38.2")
		engB.mu.Unlock()
		aOK := aPQ && strings.HasPrefix(aMode, "relay-tls:")
		bOK := bPQ && strings.HasPrefix(bMode, "relay:")
		if aOK {
			aSeesBMode = aMode
		}
		return aOK && bOK
	})

	if !strings.HasPrefix(aSeesBMode, "relay-tls:") {
		engA.mu.Lock()
		_, aMode := peerPQRelayLinkLocked(engA, "192.168.38.3")
		engA.mu.Unlock()
		engB.mu.Lock()
		_, bMode := peerPQRelayLinkLocked(engB, "192.168.38.2")
		engB.mu.Unlock()
		t.Fatalf("expected Node A to reach Node B via relay-tls, got A mode=%q B mode=%q", aMode, bMode)
	}

	// Wait briefly for 0x0B/0x0C circuit to finish binding, then verify data plane A -> R(TLS->UDP) -> B!
	rxBeforeB := engB.relays.RxPackets.Load()
	rxBeforeA := engA.relays.RxPackets.Load()
	fakeWG := make([]byte, 148)
	fakeWG[0] = 1
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		engA.onLocalWGToRelay(engB.PublicKey(), fakeWG)
		engB.onLocalWGToRelay(engA.PublicKey(), fakeWG)
		if engB.relays.RxPackets.Load() > rxBeforeB && engA.relays.RxPackets.Load() > rxBeforeA {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if engB.relays.RxPackets.Load() <= rxBeforeB {
		t.Fatalf("heterogeneous relay A(TLS)->R->B(UDP) did not deliver WG packet to B")
	}
	if engA.relays.RxPackets.Load() <= rxBeforeA {
		t.Fatalf("heterogeneous relay B(UDP)->R->A(TLS) did not deliver WG packet to A")
	}
}

package mesh

import (
	"bytes"
	"context"
	"net"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/vincent-163/wg-mesh/internal/crypto"
	"github.com/vincent-163/wg-mesh/internal/wg"
)

func TestIsLoopbackEndpoint(t *testing.T) {
	cases := []struct {
		ep   string
		want bool
	}{
		{"127.0.0.1:51820", true},
		{"127.0.0.2:41234", true},
		{"127.255.255.254:12345", true},
		{"[::1]:51820", true},
		{"192.168.1.15:51820", false},
		{"59.110.138.44:51820", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := isLoopbackEndpoint(tc.ep); got != tc.want {
			t.Errorf("isLoopbackEndpoint(%q) = %v, want %v", tc.ep, got, tc.want)
		}
	}
}

func TestRelayProxyManagerLoopback127_0_0_2(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("127.0.0.2 loopback routing test is Linux-specific")
	}

	// Simulate kernel WireGuard socket bound on wildcard 0.0.0.0:<wgPort>.
	wgSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer wgSock.Close()
	wgPort := uint16(wgSock.LocalAddr().(*net.UDPAddr).Port)

	// Also create a second wildcard socket to verify SetLocalWGPort keeps 127.0.0.2.
	wgSock2, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer wgSock2.Close()
	wgPort2 := uint16(wgSock2.LocalAddr().(*net.UDPAddr).Port)

	// Spoof socket from an unauthorized local port.
	rogueSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer rogueSock.Close()

	gotCh := make(chan []byte, 4)
	rpm := NewRelayProxyManagerWithIP(wgPort, net.IPv4(127, 0, 0, 2), func(_ crypto.Key, pkt []byte) {
		gotCh <- append([]byte(nil), pkt...)
	})
	defer rpm.Close()

	if rpm.LoopbackIP() != "127.0.0.2" {
		t.Fatalf("LoopbackIP=%q want 127.0.0.2", rpm.LoopbackIP())
	}

	_, peerPub, _ := crypto.GenerateKeyPair()
	proxyEP, err := rpm.GetOrCreate(peerPub)
	if err != nil {
		t.Fatalf("GetOrCreate: %v", err)
	}
	if !strings.HasPrefix(proxyEP, "127.0.0.2:") {
		t.Fatalf("expected 127.0.0.2:<port> proxy endpoint, got %q", proxyEP)
	}
	proxyAddr, err := net.ResolveUDPAddr("udp4", proxyEP)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Outbound from wildcard WG socket -> 127.0.0.2:<proxyPort> must be accepted
	//    (even when kernel picks src=127.0.0.1 via `table local`).
	if _, err := wgSock.WriteToUDP([]byte("wg-init-to-127-0-0-2"), proxyAddr); err != nil {
		t.Fatalf("wgSock WriteToUDP: %v", err)
	}
	select {
	case got := <-gotCh:
		if string(got) != "wg-init-to-127-0-0-2" {
			t.Fatalf("unexpected outbound payload %q", string(got))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for WG outbound packet on 127.0.0.2 proxy")
	}

	// 2. Inbound InjectFromRelay must send from 127.0.0.2:<proxyPort> -> 127.0.0.2:<wgPort>
	//    and be delivered to wildcard WG socket cleanly.
	if err := rpm.InjectFromRelay(peerPub, []byte("wg-resp-via-127-0-0-2")); err != nil {
		t.Fatalf("InjectFromRelay: %v", err)
	}
	_ = wgSock.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 128)
	n, src, err := wgSock.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("wgSock ReadFromUDP: %v", err)
	}
	if string(buf[:n]) != "wg-resp-via-127-0-0-2" {
		t.Fatalf("unexpected injected payload %q", string(buf[:n]))
	}
	if src == nil || src.IP.String() != "127.0.0.2" || src.Port != proxyAddr.Port {
		t.Fatalf("expected injected src=%s, got %v", proxyEP, src)
	}

	// 3. Unauthorized local port on 127.0.0.2 must still be rejected.
	_, _ = rogueSock.WriteToUDP([]byte("rogue-packet"), proxyAddr)
	waitUntil(t, 2*time.Second, "rogue local port dropped", func() bool {
		return rpm.DroppedInvalidSource.Load() >= 1
	})

	// 4. SetLocalWGPort must preserve 127.0.0.2 (never revert to 127.0.0.1).
	rpm.SetLocalWGPort(wgPort2)
	if err := rpm.InjectFromRelay(peerPub, []byte("after-port-update")); err != nil {
		t.Fatalf("InjectFromRelay after SetLocalWGPort: %v", err)
	}
	_ = wgSock2.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, src, err = wgSock2.ReadFromUDP(buf)
	if err != nil || string(buf[:n]) != "after-port-update" || src.IP.String() != "127.0.0.2" {
		t.Fatalf("post-update delivery failed: n=%d data=%q src=%v err=%v", n, string(buf[:n]), src, err)
	}
}

func TestWSL2MirroredDirectNATAndLoopbackProxy(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("127.0.0.2 loopback integration test is Linux-specific")
	}

	// Bind two wildcard UDP sockets to simulate kernel WireGuard sockets on both nodes.
	wgSockA, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer wgSockA.Close()
	wgPortA := uint16(wgSockA.LocalAddr().(*net.UDPAddr).Port)

	wgSockB, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer wgSockB.Close()
	wgPortB := uint16(wgSockB.LocalAddr().(*net.UDPAddr).Port)

	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	dirA := t.TempDir()
	dirB := t.TempDir()

	// Node A simulates a WSL2 mirrored host (127.0.0.2 proxy + LocalNativeWGUnavailable).
	engA, err := NewEngine(Config{
		PSK:                      psk,
		Subnet:                   "192.168.88.0/24",
		Interface:                wg.SanitizeTestInterfaceName("wg-wsl-a"),
		StateDir:                 dirA,
		Hostname:                 "wsl2-mirrored-node",
		ControlPort:              0,
		WGPort:                   wgPortA,
		PinnedIP:                 "192.168.88.23",
		DiscoveryWait:            100 * time.Millisecond,
		EnableDHT:                false,
		EnableTracker:            false,
		DryRunWG:                 true,
		AllowRelay:               true,
		AllowPrivateDiscovery:    true,
		LinkProbeIntv:            250 * time.Millisecond,
		LocalNativeWGUnavailable: true,
		RelayLoopbackIP:          "127.0.0.2",
	})
	if err != nil {
		t.Fatalf("NewEngine A: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = engA.Run(ctx) }()

	waitUntil(t, 5*time.Second, "engA listening", func() bool {
		return engA.ActualControlPort() != 0
	})
	addrA := "127.0.0.1:" + strconv.Itoa(int(engA.ActualControlPort()))

	// Node B simulates a normal peer (e.g. same-LAN Linux host).
	engB, err := NewEngine(Config{
		PSK:                   psk,
		Subnet:                "192.168.88.0/24",
		Interface:             wg.SanitizeTestInterfaceName("wg-peer-b"),
		StateDir:              dirB,
		Hostname:              "lan-peer-node",
		ControlPort:           0,
		WGPort:                wgPortB,
		PinnedIP:              "192.168.88.2",
		DiscoveryWait:         100 * time.Millisecond,
		EnableDHT:             false,
		EnableTracker:         false,
		BootstrapPeers:        []string{addrA},
		DryRunWG:              true,
		AllowRelay:            true,
		AllowPrivateDiscovery: true,
		LinkProbeIntv:         250 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewEngine B: %v", err)
	}
	go func() { _ = engB.Run(ctx) }()

	var proxyEPA, proxyEPB string
	waitUntil(t, 12*time.Second, "both nodes settle in direct-nat with 127.0.0.2 on A", func() bool {
		stA := engA.Status()
		stB := engB.Status()
		if stA.ProxyLoopbackIP != "127.0.0.2" {
			return false
		}
		if len(stA.Peers) != 1 || len(stB.Peers) != 1 {
			return false
		}
		pA := stA.Peers[0]
		pB := stB.Peers[0]
		if pA.PQState != "pq-1rtt" || pB.PQState != "pq-1rtt" {
			return false
		}
		if pA.LinkMode != "direct-nat" || pB.LinkMode != "direct-nat" {
			return false
		}
		if !strings.HasPrefix(pA.ActiveEndpoint, "127.0.0.2:") {
			return false
		}
		if !strings.HasPrefix(pB.ActiveEndpoint, "127.0.0.1:") {
			return false
		}
		proxyEPA = pA.ActiveEndpoint
		proxyEPB = pB.ActiveEndpoint
		return true
	})

	// Wait across multiple LinkProbeIntv cycles to confirm neither side flaps back to "direct"!
	time.Sleep(1 * time.Second)
	stA := engA.Status()
	stB := engB.Status()
	if stA.Peers[0].LinkMode != "direct-nat" || stB.Peers[0].LinkMode != "direct-nat" {
		t.Fatalf("link flapped out of direct-nat: A=%s B=%s", stA.Peers[0].LinkMode, stB.Peers[0].LinkMode)
	}

	// Verify actual single-layer 0x0A WireGuard datagram round-trip across the 127.0.0.2 <-> 127.0.0.1 proxies!
	// Craft a valid 148-byte WireGuard Handshake Initiation (type=1, reserved=0,0,0) and 92-byte Response (type=2).
	wgInit := make([]byte, 148)
	wgInit[0] = 1
	copy(wgInit[4:], []byte("WSL2_MIRRORED_HANDSHAKE_INIT_OK"))

	wgResp := make([]byte, 92)
	wgResp[0] = 2
	copy(wgResp[4:], []byte("WSL2_MIRRORED_HANDSHAKE_RESP_OK"))

	addrProxyA, _ := net.ResolveUDPAddr("udp4", proxyEPA)
	addrProxyB, _ := net.ResolveUDPAddr("udp4", proxyEPB)

	// A's kernel WG -> A's 127.0.0.2 proxy -> 0x0A -> B's 127.0.0.1 proxy -> B's kernel WG!
	if _, err := wgSockA.WriteToUDP(wgInit, addrProxyA); err != nil {
		t.Fatalf("wgSockA write: %v", err)
	}
	_ = wgSockB.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 256)
	n, srcB, err := wgSockB.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("wgSockB did not receive 0x0A WG init from WSL2 node: %v", err)
	}
	if !bytes.Equal(buf[:n], wgInit) {
		t.Fatalf("wgSockB received mismatched WG init (%d bytes)", n)
	}
	if srcB == nil || srcB.String() != proxyEPB {
		t.Fatalf("wgSockB expected src=%s, got %v", proxyEPB, srcB)
	}

	// B's kernel WG -> B's 127.0.0.1 proxy -> 0x0A -> A's 127.0.0.2 proxy -> A's kernel WG (bypassing 127.0.0.1)!
	if _, err := wgSockB.WriteToUDP(wgResp, addrProxyB); err != nil {
		t.Fatalf("wgSockB write: %v", err)
	}
	_ = wgSockA.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, srcA, err := wgSockA.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("wgSockA did not receive 0x0A WG resp via 127.0.0.2 proxy: %v", err)
	}
	if !bytes.Equal(buf[:n], wgResp) {
		t.Fatalf("wgSockA received mismatched WG resp (%d bytes)", n)
	}
	if srcA == nil || srcA.String() != proxyEPA {
		t.Fatalf("wgSockA expected src=%s, got %v", proxyEPA, srcA)
	}
}

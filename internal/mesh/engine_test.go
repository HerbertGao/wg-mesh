package mesh

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vincent-163/wg-mesh/internal/crypto"
	"github.com/vincent-163/wg-mesh/internal/discovery"
)

func waitUntil(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timed out after %v waiting for: %s", timeout, desc)
}

func startNode(t *testing.T, ctx context.Context, cfg Config) *Engine {
	t.Helper()
	eng, err := NewEngine(cfg)
	if err != nil {
		t.Fatalf("NewEngine(%s): %v", cfg.Hostname, err)
	}
	nodeCtx, nodeCancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = eng.Run(nodeCtx)
	}()
	t.Cleanup(func() {
		nodeCancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
		// Give any in-flight wgSyncLoop atomic write a moment to exit before TempDir cleanup.
		time.Sleep(40 * time.Millisecond)
	})
	// Wait until UDP socket is bound
	waitUntil(t, 3*time.Second, cfg.Hostname+" udp bind", func() bool {
		return eng.ActualControlPort() != 0
	})
	return eng
}

// TestZeroConfigMesh_SmallestIP_Gossip_WrongPSK_Conflict verifies:
// 1. Node A starts with ONLY a PSK -> auto-generates WG keypair & picks smallest free IP 192.168.38.1
// 2. Node B discovers Node A via a real BEP 3 HTTP BT Tracker -> picks 192.168.38.2 & registers to A
// 3. Node C starts knowing ONLY Node B (no tracker, no A) -> discovers Node A via Gossip Peer Discovery,
//    picks smallest free IP 192.168.38.3, Noise-authenticates BOTH A & B, registers to ALL peers!
// 4. Rogue node with wrong PSK is silently dropped (DroppedInvalidMAC > 0, never enters registry)
// 5. Strict attacker trying to claim 192.168.38.1 is rejected (FCFS immutable lock), while an auto node
//    resolves conflict automatically by taking the next smallest free IP (192.168.38.4).
func TestZeroConfigMesh_SmallestIP_Gossip_WrongPSK_Conflict(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}

	// Spin up an in-process BEP 3 HTTP BitTorrent Tracker!
	var trMu sync.Mutex
	trPeers := make(map[string]map[string]uint16) // info_hash_hex -> ip:port -> port
	trackerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		ih := fmt.Sprintf("%x", []byte(q.Get("info_hash")))
		var port int
		_, _ = fmt.Sscanf(q.Get("port"), "%d", &port)
		trMu.Lock()
		if trPeers[ih] == nil {
			trPeers[ih] = make(map[string]uint16)
		}
		if port > 0 {
			trPeers[ih][fmt.Sprintf("127.0.0.1:%d", port)] = uint16(port)
		}
		var compact []byte
		for _, p := range trPeers[ih] {
			compact = append(compact, 127, 0, 0, 1)
			compact = binary.BigEndian.AppendUint16(compact, p)
		}
		trMu.Unlock()
		resp, _ := discovery.BencodeEncode(map[string]any{
			"interval": 30,
			"peers":    compact,
		})
		_, _ = w.Write(resp)
	}))
	defer trackerSrv.Close()

	// 1. Start Node A (first node in mesh, only PSK + tracker!)
	dirA := t.TempDir()
	nodeA := startNode(t, ctx, Config{
		PSK:           psk,
		Hostname:      "node-a",
		StateDir:      dirA,
		ControlPort:   0, // ephemeral UDP port
		WGPort:        52821,
		DiscoveryWait: 400 * time.Millisecond,
		EnableDHT:     false,
		EnableTracker: true,
		Trackers:      []string{trackerSrv.URL + "/announce"},
		DryRunWG:      true,
		AllowRelay:    true,
		LinkProbeIntv: 1 * time.Second,
	})
	waitUntil(t, 5*time.Second, "nodeA picks 192.168.38.1", func() bool {
		return nodeA.LocalIP().IsValid() && nodeA.LocalIP().String() == "192.168.38.1"
	})

	// 2. Start Node B (discovers Node A purely via BT Tracker -> must auto-pick 192.168.38.2!)
	dirB := t.TempDir()
	nodeB := startNode(t, ctx, Config{
		PSK:           psk,
		Hostname:      "node-b",
		StateDir:      dirB,
		ControlPort:   0,
		WGPort:        52822,
		DiscoveryWait: 3 * time.Second,
		EnableDHT:     false,
		EnableTracker: true,
		Trackers:      []string{trackerSrv.URL + "/announce"},
		DryRunWG:      true,
		AllowRelay:    true,
		LinkProbeIntv: 1 * time.Second,
	})
	waitUntil(t, 8*time.Second, "nodeB discovers A via tracker and picks 192.168.38.2", func() bool {
		return nodeB.LocalIP().IsValid() && nodeB.LocalIP().String() == "192.168.38.2"
	})
	waitUntil(t, 5*time.Second, "nodeA registers nodeB as 192.168.38.2", func() bool {
		b, ok := nodeA.Registry().GetByIP("192.168.38.2")
		return ok && b.PublicKey == nodeB.PublicKey().Base64()
	})

	// 3. Start Node C knowing ONLY Node B (NO tracker, NO Node A!) -> must discover A via Gossip and pick .3!
	dirC := t.TempDir()
	nodeC := startNode(t, ctx, Config{
		PSK:            psk,
		Hostname:       "node-c",
		StateDir:       dirC,
		ControlPort:    0,
		WGPort:         52823,
		DiscoveryWait:  3 * time.Second,
		EnableDHT:      false,
		EnableTracker:  false,
		BootstrapPeers: []string{fmt.Sprintf("127.0.0.1:%d", nodeB.ActualControlPort())},
		DryRunWG:       true,
		AllowRelay:     true,
		LinkProbeIntv:  1 * time.Second,
	})
	waitUntil(t, 8*time.Second, "nodeC picks 192.168.38.3 and discovers A via Gossip", func() bool {
		if !nodeC.LocalIP().IsValid() || nodeC.LocalIP().String() != "192.168.38.3" {
			return false
		}
		_, hasA := nodeC.Registry().GetByIP("192.168.38.1")
		_, hasB := nodeC.Registry().GetByIP("192.168.38.2")
		_, aHasC := nodeA.Registry().GetByIP("192.168.38.3")
		return hasA && hasB && aHasC
	})

	// Verify wireguard.conf on Node A contains B, C, PrivateKey, and PresharedKey
	waitUntil(t, 4*time.Second, "nodeA wireguard.conf contains B, C, PrivateKey, and PresharedKey", func() bool {
		wgConfBytes, err := os.ReadFile(dirA + "/wireguard.conf")
		if err != nil {
			return false
		}
		wgConf := string(wgConfBytes)
		return strings.Contains(wgConf, "PrivateKey = ") && strings.Contains(wgConf, "PresharedKey = ") &&
			strings.Contains(wgConf, "AllowedIPs = 192.168.38.2/32") && strings.Contains(wgConf, "AllowedIPs = 192.168.38.3/32")
	})

	// 4. Rogue node with WRONG PSK dials Node A -> must be silently dropped!
	wrongPSK, _ := crypto.GeneratePSK()
	rogue := startNode(t, ctx, Config{
		PSK:            wrongPSK,
		Hostname:       "rogue",
		StateDir:       t.TempDir(),
		ControlPort:    0,
		WGPort:         52829,
		DiscoveryWait:  200 * time.Millisecond,
		EnableDHT:      false,
		EnableTracker:  false,
		BootstrapPeers: []string{fmt.Sprintf("127.0.0.1:%d", nodeA.ActualControlPort())},
		DryRunWG:       true,
	})
	waitUntil(t, 4*time.Second, "nodeA silently drops wrong-PSK packets", func() bool {
		return nodeA.Status().DroppedInvalidMAC > 0
	})
	if _, found := nodeA.Registry().GetByPubKey(rogue.PublicKey().Base64()); found {
		t.Fatalf("rogue node with wrong PSK must NEVER be registered")
	}

	// 5. Attacker with valid PSK tries to steal 192.168.38.1 (StrictIP=true) -> MUST be rejected!
	attacker := startNode(t, ctx, Config{
		PSK:            psk,
		Hostname:       "hijacker",
		StateDir:       t.TempDir(),
		ControlPort:    0,
		WGPort:         52828,
		PinnedIP:       "192.168.38.1",
		StrictIP:       true,
		EnableDHT:      false,
		EnableTracker:  false,
		BootstrapPeers: []string{fmt.Sprintf("127.0.0.1:%d", nodeA.ActualControlPort())},
		DryRunWG:       true,
	})
	waitUntil(t, 5*time.Second, "nodeA logs FCFS conflict rejecting hijacker", func() bool {
		return len(nodeA.Registry().Conflicts()) > 0
	})
	b1, _ := nodeA.Registry().GetByIP("192.168.38.1")
	if b1.PublicKey != nodeA.PublicKey().Base64() {
		t.Fatalf("192.168.38.1 was overwritten! owner=%s", b1.PublicKey)
	}
	if _, found := nodeA.Registry().GetByPubKey(attacker.PublicKey().Base64()); found {
		t.Fatalf("hijacker should not have been registered")
	}
}

// TestAutoRelayAndDataPlaneForwarding verifies:
// - Node B and Node C have DisableDirect=true (simulating strict double symmetric NAT)
// - Both connect to Relay Node A
// - B and C discover each other via A's Gossip, complete end-to-end Noise_XXpsk0 handshake RELAYED through A,
//   register each other's IP & PubKey, switch their WireGuard endpoints to 127.0.0.1:<local_relay_proxy>,
//   and real UDP packets sent into B's local relay proxy arrive at C's local WireGuard port (and reply returns)!
func TestAutoRelayAndDataPlaneForwarding(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	psk, _ := crypto.GeneratePSK()

	// Create fake local WireGuard UDP listener for Node C to verify relayed data-plane delivery!
	fakeWGC, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer fakeWGC.Close()
	wgPortC := uint16(fakeWGC.LocalAddr().(*net.UDPAddr).Port)

	fakeWGB, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer fakeWGB.Close()
	wgPortB := uint16(fakeWGB.LocalAddr().(*net.UDPAddr).Port)

	// Start Relay Node A (publicly reachable)
	nodeA := startNode(t, ctx, Config{
		PSK:           psk,
		Hostname:      "relay-a",
		StateDir:      t.TempDir(),
		ControlPort:   0,
		WGPort:        53820,
		PinnedIP:      "192.168.38.1",
		EnableDHT:     false,
		EnableTracker: false,
		DryRunWG:      true,
		AllowRelay:    true,
		LinkProbeIntv: 1 * time.Second,
	})
	relayAddr := fmt.Sprintf("127.0.0.1:%d", nodeA.ActualControlPort())

	// Start NATed Node B (can ONLY reach Relay A directly)
	nodeB := startNode(t, ctx, Config{
		PSK:            psk,
		Hostname:       "nat-b",
		StateDir:       t.TempDir(),
		ControlPort:    0,
		WGPort:         wgPortB,
		DiscoveryWait:  2 * time.Second,
		EnableDHT:      false,
		EnableTracker:  false,
		BootstrapPeers: []string{relayAddr},
		DryRunWG:       true,
		DisableDirect:  true, // forces relay mode for B <-> C!
		AllowRelay:     true,
		LinkProbeIntv:  1 * time.Second,
	})
	waitUntil(t, 5*time.Second, "nodeB registers .2 on relay A", func() bool {
		return nodeB.LocalIP().IsValid() && nodeB.LocalIP().String() == "192.168.38.2"
	})

	// Start NATed Node C (can ONLY reach Relay A directly)
	nodeC := startNode(t, ctx, Config{
		PSK:            psk,
		Hostname:       "nat-c",
		StateDir:       t.TempDir(),
		ControlPort:    0,
		WGPort:         wgPortC,
		DiscoveryWait:  2 * time.Second,
		EnableDHT:      false,
		EnableTracker:  false,
		BootstrapPeers: []string{relayAddr},
		DryRunWG:       true,
		DisableDirect:  true, // forces relay mode for B <-> C!
		AllowRelay:     true,
		LinkProbeIntv:  1 * time.Second,
	})

	// Wait for B and C to discover each other via A, complete end-to-end relayed Noise handshake,
	// register each other, and auto-switch WireGuard link mode to relay:<relay-a>!
	var bRelayEndpointForC string
	waitUntil(t, 12*time.Second, "B and C complete relayed auth and switch to relay endpoint", func() bool {
		stB := nodeB.Status()
		stC := nodeC.Status()
		var bHasC, cHasB bool
		for _, p := range stB.Peers {
			if p.PublicKey == nodeC.PublicKey().Base64() && strings.HasPrefix(p.LinkMode, "relay:") && strings.HasPrefix(p.ActiveEndpoint, "127.0.0.1:") {
				bHasC = true
				bRelayEndpointForC = p.ActiveEndpoint
			}
		}
		for _, p := range stC.Peers {
			if p.PublicKey == nodeB.PublicKey().Base64() && strings.HasPrefix(p.LinkMode, "relay:") {
				cHasB = true
			}
		}
		return bHasC && cHasB
	})

	// Now verify actual WireGuard data-plane relay: send a datagram from fakeWGB -> bRelayEndpointForC -> Relay A -> fakeWGC,
	// then echo it from fakeWGC back to the proxy address -> Relay A -> fakeWGB!
	cDone := make(chan string, 1)
	go func() {
		buf := make([]byte, 1024)
		_ = fakeWGC.SetReadDeadline(time.Now().Add(4 * time.Second))
		n, src, err := fakeWGC.ReadFromUDP(buf)
		if err != nil {
			cDone <- "ERR:" + err.Error()
			return
		}
		msg := string(buf[:n])
		// Kernel WireGuard replies directly to the source loopback relay proxy address `src`!
		_, _ = fakeWGC.WriteToUDP([]byte("PONG:"+msg), src)
		cDone <- msg
	}()

	proxyAddr, err := net.ResolveUDPAddr("udp4", bRelayEndpointForC)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fakeWGB.WriteToUDP([]byte("WG-CIPHERTEXT-PING"), proxyAddr); err != nil {
		t.Fatal(err)
	}

	gotAtC := <-cDone
	if gotAtC != "WG-CIPHERTEXT-PING" {
		t.Fatalf("expected C to receive relayed WG datagram, got %q", gotAtC)
	}

	buf := make([]byte, 1024)
	_ = fakeWGB.SetReadDeadline(time.Now().Add(4 * time.Second))
	n, _, err := fakeWGB.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("expected B to receive relayed WG reply, err=%v", err)
	}
	if string(buf[:n]) != "PONG:WG-CIPHERTEXT-PING" {
		t.Fatalf("unexpected reply at B: %q", string(buf[:n]))
	}
	if nodeA.Status().RelayForwardedPkts == 0 {
		t.Fatalf("expected relay A to record forwarded packets")
	}
}

// TestAutomaticLinkSwitchDirectToRelayAndBack verifies that when a peer's direct control path
// becomes unhealthy while a relay path is healthy, the node automatically switches direct -> relay,
// and when direct recovers (PING/PONG succeeds), it automatically switches back relay -> direct!
func TestAutomaticLinkSwitchDirectToRelayAndBack(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	psk, _ := crypto.GeneratePSK()

	nodeA := startNode(t, ctx, Config{
		PSK:           psk,
		Hostname:      "switch-relay-a",
		StateDir:      t.TempDir(),
		ControlPort:   0,
		WGPort:        54820,
		PinnedIP:      "192.168.38.1",
		EnableDHT:     false,
		EnableTracker: false,
		DryRunWG:      true,
		AllowRelay:    true,
		LinkProbeIntv: 500 * time.Millisecond,
	})
	addrA := fmt.Sprintf("127.0.0.1:%d", nodeA.ActualControlPort())

	nodeB := startNode(t, ctx, Config{
		PSK:            psk,
		Hostname:       "switch-b",
		StateDir:       t.TempDir(),
		ControlPort:    0,
		WGPort:         54821,
		DiscoveryWait:  1 * time.Second,
		EnableDHT:      false,
		EnableTracker:  false,
		BootstrapPeers: []string{addrA},
		DryRunWG:       true,
		AllowRelay:     true,
		LinkProbeIntv:  500 * time.Millisecond,
	})
	waitUntil(t, 5*time.Second, "nodeB gets .2", func() bool {
		return nodeB.LocalIP().IsValid() && nodeB.LocalIP().String() == "192.168.38.2"
	})

	nodeC := startNode(t, ctx, Config{
		PSK:            psk,
		Hostname:       "switch-c",
		StateDir:       t.TempDir(),
		ControlPort:    0,
		WGPort:         54822,
		DiscoveryWait:  1 * time.Second,
		EnableDHT:      false,
		EnableTracker:  false,
		BootstrapPeers: []string{addrA},
		DryRunWG:       true,
		AllowRelay:     true,
		LinkProbeIntv:  500 * time.Millisecond,
	})

	// 1. Wait for B <-> C direct link to be established via Gossip
	waitUntil(t, 8*time.Second, "B and C connect directly", func() bool {
		for _, p := range nodeB.Status().Peers {
			if p.PublicKey == nodeC.PublicKey().Base64() && p.LinkMode == "direct" && p.DirectReachable {
				return true
			}
		}
		return false
	})

	// 2. Simulate direct path failure between B and C (e.g., transient firewall/NAT drop):
	//    mark direct pong stale + fail streak on B for C while relay A remains healthy!
	nodeB.mu.Lock()
	psC := nodeB.peers[nodeC.PublicKey()]
	psC.lastDirectPong = time.Now().Add(-30 * time.Second)
	psC.directFailStreak = 4
	psC.directOKStreak = 0
	// Ensure relay candidate A is fresh
	psC.relayCandidates[nodeA.PublicKey()] = relayCandidate{rttMs: 10, lastSeen: time.Now()}
	nodeB.mu.Unlock()

	nodeB.probeAndEvaluateLinks()

	// Verify B switched C from direct -> relay:A!
	var switchedToRelay bool
	for _, p := range nodeB.Status().Peers {
		if p.PublicKey == nodeC.PublicKey().Base64() && strings.HasPrefix(p.LinkMode, "relay:") && p.LinkSwitchCount >= 1 {
			switchedToRelay = true
		}
	}
	if !switchedToRelay {
		t.Fatalf("expected nodeB to auto-switch C to relay on direct failure; status=%+v", nodeB.Status().Peers)
	}

	// 3. Simulate direct path recovery (fresh direct PONGs & cooldown elapsed) -> verify switch back to direct!
	nodeB.mu.Lock()
	psC = nodeB.peers[nodeC.PublicKey()]
	psC.lastDirectPong = time.Now()
	psC.directFailStreak = 0
	psC.directOKStreak = 3
	psC.directRTTMs = 2
	psC.lastLinkSwitch = time.Now().Add(-20 * time.Second)
	nodeB.mu.Unlock()

	nodeB.probeAndEvaluateLinks()

	var switchedBackToDirect bool
	for _, p := range nodeB.Status().Peers {
		if p.PublicKey == nodeC.PublicKey().Base64() && p.LinkMode == "direct" && p.LinkSwitchCount >= 2 {
			switchedBackToDirect = true
		}
	}
	if !switchedBackToDirect {
		t.Fatalf("expected nodeB to auto-switch C back to direct on recovery; status=%+v", nodeB.Status().Peers)
	}
}

func TestLANPriority_NoRehandshakeStorm_And_DirectNatRecovery(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}

	nodeA := startNode(t, ctx, Config{
		PSK:           psk,
		Hostname:      "lan-a",
		StateDir:      t.TempDir(),
		ControlPort:   0,
		WGPort:        53901,
		PinnedIP:      "192.168.38.1",
		EnableDHT:     false,
		EnableTracker: false,
		DryRunWG:      true,
		AllowRelay:    true,
		LinkProbeIntv: 500 * time.Millisecond,
	})
	waitUntil(t, 3*time.Second, "nodeA local IP", func() bool { return nodeA.LocalIP().IsValid() })

	nodeB := startNode(t, ctx, Config{
		PSK:            psk,
		Hostname:       "lan-b",
		StateDir:       t.TempDir(),
		ControlPort:    0,
		WGPort:         53902,
		PinnedIP:       "192.168.38.2",
		EnableDHT:      false,
		EnableTracker:  false,
		BootstrapPeers: []string{fmt.Sprintf("127.0.0.1:%d", nodeA.ActualControlPort())},
		DryRunWG:       true,
		AllowRelay:        true,
		LinkProbeIntv:     500 * time.Millisecond,
		ExcludeLANSubnets: []string{"10.99.0.0/24"},
	})
	waitUntil(t, 5*time.Second, "nodeB connects to nodeA", func() bool {
		for _, p := range nodeB.Status().Peers {
			if p.PublicKey == nodeA.PublicKey().Base64() && p.DirectReachable {
				return true
			}
		}
		return false
	})

	// 1. Verify private LAN IP classifier excludes wg-mesh (192.168.38.x) and configured ExcludeLANSubnets (10.99.0.x)
	if !nodeB.isPrivateLANIP(net.ParseIP("192.168.1.10")) {
		t.Fatalf("expected 192.168.1.10 to be classified as private LAN IP")
	}
	if !nodeB.isPrivateLANIP(net.ParseIP("10.0.10.20")) {
		t.Fatalf("expected 10.0.10.20 to be classified as private LAN IP")
	}
	if nodeB.isPrivateLANIP(net.ParseIP("192.168.38.2")) {
		t.Fatalf("expected wg-mesh overlay 192.168.38.2 NOT to be classified as physical LAN IP")
	}
	if nodeB.isPrivateLANIP(net.ParseIP("10.99.0.2")) {
		t.Fatalf("expected excluded overlay 10.99.0.2 NOT to be classified as physical LAN IP")
	}
	if nodeB.isPrivateLANIP(net.ParseIP("203.0.113.10")) {
		t.Fatalf("expected public IP 203.0.113.10 NOT to be classified as private LAN IP")
	}

	// 2. Verify dialCandidateAddress does NOT trigger a redundant re-handshake for an already-healthy peer
	// Allow any initial LAN-upgrade handshake from MsgRegister to settle first.
	time.Sleep(300 * time.Millisecond)
	nodeB.mu.Lock()
	psA := nodeB.peers[nodeA.PublicKey()]
	beforeIdx := psA.directSession.sess.LocalIndex
	targetEP := psA.directSession.remoteAddr.String()
	nodeB.candidates[targetEP] = time.Now().Add(-1 * time.Minute) // expire rate limit
	nodeB.mu.Unlock()

	nodeB.dialCandidateAddress(targetEP, "tracker:test")
	time.Sleep(150 * time.Millisecond)

	nodeB.mu.Lock()
	afterIdx := nodeB.peers[nodeA.PublicKey()].directSession.sess.LocalIndex
	nodeB.mu.Unlock()
	if afterIdx != beforeIdx {
		t.Fatalf("redundant re-handshake occurred for healthy peer: localIdx changed %d -> %d", beforeIdx, afterIdx)
	}

	// 3. Verify healthy LAN directSession is NOT overwritten by a WAN installSession
	lanAddr := &net.UDPAddr{IP: net.ParseIP("192.168.1.10"), Port: 51821}
	wanAddr := &net.UDPAddr{IP: net.ParseIP("198.51.100.20"), Port: 51821}
	nodeB.mu.Lock()
	psA = nodeB.peers[nodeA.PublicKey()]
	origSess := psA.directSession.sess
	psA.directSession.remoteAddr = lanAddr
	psA.controlEndpoint = lanAddr.String()
	psA.lastDirectPong = time.Now()
	psA.directFailStreak = 0
	nodeB.mu.Unlock()

	fakeWANSess := &crypto.TransportSession{LocalIndex: 999999, RemotePub: nodeA.PublicKey()}
	nodeB.installSession(fakeWANSess, wanAddr, crypto.Key{})

	nodeB.mu.Lock()
	gotAddr := nodeB.peers[nodeA.PublicKey()].directSession.remoteAddr.String()
	gotCtrl := nodeB.peers[nodeA.PublicKey()].controlEndpoint
	// Restore loopback remoteAddr for next check
	nodeB.peers[nodeA.PublicKey()].directSession.sess = origSess
	nodeB.peers[nodeA.PublicKey()].directSession.remoteAddr = &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: int(nodeA.ActualControlPort())}
	nodeB.peers[nodeA.PublicKey()].controlEndpoint = fmt.Sprintf("127.0.0.1:%d", nodeA.ActualControlPort())
	nodeB.mu.Unlock()

	if gotAddr != lanAddr.String() || gotCtrl != lanAddr.String() {
		t.Fatalf("healthy LAN session was downgraded by WAN session: addr=%s ctrl=%s", gotAddr, gotCtrl)
	}

	// 4. Verify direct-nat recovers back to native direct once native WG is unblocked & cooldown passes
	nodeB.mu.Lock()
	psA = nodeB.peers[nodeA.PublicKey()]
	psA.linkMode = "direct-nat"
	psA.activeEndpoint = "127.0.0.1:44444"
	psA.directWGFailedUntil = time.Time{}
	psA.peerBehindNAT = false
	psA.directOKStreak = 3
	psA.lastDirectPong = time.Now()
	psA.lastLinkSwitch = time.Now().Add(-30 * time.Second)
	nodeB.mu.Unlock()

	nodeB.probeAndEvaluateLinks()

	var recoveredDirect bool
	for _, p := range nodeB.Status().Peers {
		if p.PublicKey == nodeA.PublicKey().Base64() && p.LinkMode == "direct" && p.ActiveEndpoint != "" {
			recoveredDirect = true
		}
	}
	if !recoveredDirect {
		t.Fatalf("expected direct-nat to upgrade back to native direct; peers=%+v", nodeB.Status().Peers)
	}
}

// TestPQ1RTT_32BytePin_CacheReload_And_Rekey verifies:
// 1. Cold start: PSK-authenticated Phase 0 bootstrap transfers 261 KB Classic McEliece PKs via upper-layer chunks,
//    verifies 32-byte SHA-512 PQKeyID, saves to disk cache, and upgrades to Phase 1 1-RTT single-MTU PQ handshake.
// 2. Both peers derive identical per-peer PQ WGPairPSK (distinct from static mesh WGPresharedKey) in wireguard.conf.
// 3. Restarting Node B with cached PKs reconnects via direct 1-RTT Phase 1 with ZERO Phase 0 bootstraps!
// 4. Periodic 1-RTT PQ rekey rotates both peers' WGPairPSK in lockstep.
// 5. 32-byte PinnedPQKeys config rejects a peer whose PQKeyID doesn't match the configured 32-byte fingerprint.
func TestPQ1RTT_32BytePin_CacheReload_And_Rekey(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	staticMeshPSK := crypto.DeriveNetworkKeys(psk, "192.168.38.0/24").WGPresharedKey.Base64()

	dirA := t.TempDir()
	nodeA := startNode(t, ctx, Config{
		PSK:           psk,
		Hostname:      "pq-a",
		StateDir:      dirA,
		ControlPort:   0,
		WGPort:        55820,
		PinnedIP:      "192.168.38.1",
		EnableDHT:     false,
		EnableTracker: false,
		DryRunWG:      true,
		AllowRelay:    true,
		LinkProbeIntv: 400 * time.Millisecond,
		PQRekeyIntv:   1200 * time.Millisecond,
	})
	addrA := fmt.Sprintf("127.0.0.1:%d", nodeA.ActualControlPort())

	// Start Node B with its own cancellable context so we can test disk-cache reload on restart!
	ctxB1, cancelB1 := context.WithCancel(ctx)
	dirB := t.TempDir()
	nodeB1 := startNode(t, ctxB1, Config{
		PSK:            psk,
		Hostname:       "pq-b",
		StateDir:       dirB,
		ControlPort:    0,
		WGPort:         55821,
		PinnedIP:       "192.168.38.2",
		EnableDHT:      false,
		EnableTracker:  false,
		BootstrapPeers: []string{addrA},
		DryRunWG:       true,
		AllowRelay:     true,
		LinkProbeIntv:  400 * time.Millisecond,
		PQRekeyIntv:    1200 * time.Millisecond,
	})

	// 1. Wait for Phase 0 PK sync -> Phase 1 1-RTT PQ completion on BOTH sides
	waitUntil(t, 10*time.Second, "A and B complete PQ-1RTT handshake", func() bool {
		stA := nodeA.Status()
		stB := nodeB1.Status()
		var aOK, bOK bool
		for _, p := range stA.Peers {
			if p.PublicKey == nodeB1.PublicKey().Base64() && p.PQState == "pq-1rtt" && p.PQKeyID == nodeB1.PQKeyID().Base64() {
				aOK = true
			}
		}
		for _, p := range stB.Peers {
			if p.PublicKey == nodeA.PublicKey().Base64() && p.PQState == "pq-1rtt" && p.PQKeyID == nodeA.PQKeyID().Base64() {
				bOK = true
			}
		}
		return aOK && bOK && stA.PQCachedPeers >= 1 && stB.PQCachedPeers >= 1
	})

	// 2. Verify both sides wrote the EXACT SAME per-peer PQ WGPairPSK (different from static mesh PSK)
	var firstPairPSK crypto.Key
	waitUntil(t, 4*time.Second, "matching per-peer PQ WGPairPSK on A and B", func() bool {
		nodeA.mu.Lock()
		pskA := nodeA.peers[nodeB1.PublicKey()].wgPairPSK
		nodeA.mu.Unlock()
		nodeB1.mu.Lock()
		pskB := nodeB1.peers[nodeA.PublicKey()].wgPairPSK
		nodeB1.mu.Unlock()
		if !pskA.IsZero() && pskA == pskB && pskA.Base64() != staticMeshPSK {
			firstPairPSK = pskA
			return true
		}
		return false
	})
	waitUntil(t, 4*time.Second, "nodeA wireguard.conf contains per-peer PQ PresharedKey", func() bool {
		wgConfA, err := os.ReadFile(dirA + "/wireguard.conf")
		if err != nil {
			return false
		}
		nodeA.mu.Lock()
		curPSK := nodeA.peers[nodeB1.PublicKey()].wgPairPSK
		nodeA.mu.Unlock()
		return strings.Contains(string(wgConfA), "PresharedKey = "+firstPairPSK.Base64()) ||
			(!curPSK.IsZero() && strings.Contains(string(wgConfA), "PresharedKey = "+curPSK.Base64()))
	})

	// 3. Wait for automatic periodic 1-RTT PQ rekey and confirm WGPairPSK rotates identically on BOTH sides!
	waitUntil(t, 6*time.Second, "periodic 1-RTT PQ rekey rotates WGPairPSK", func() bool {
		nodeA.mu.Lock()
		pskA := nodeA.peers[nodeB1.PublicKey()].wgPairPSK
		hsA := nodeA.peers[nodeB1.PublicKey()].pqHandshakeCount
		nodeA.mu.Unlock()
		nodeB1.mu.Lock()
		pskB := nodeB1.peers[nodeA.PublicKey()].wgPairPSK
		nodeB1.mu.Unlock()
		return hsA >= 2 && pskA == pskB && !pskA.IsZero() && pskA != firstPairPSK
	})

	// 4. Stop Node B1 and restart Node B2 in the SAME StateDir -> MUST load cached PK & connect in 1 RTT with 0 bootstraps!
	cancelB1()
	time.Sleep(150 * time.Millisecond)

	nodeB2 := startNode(t, ctx, Config{
		PSK:           psk,
		Hostname:      "pq-b",
		StateDir:      dirB,
		ControlPort:   0,
		WGPort:        55821,
		PinnedIP:      "192.168.38.2",
		EnableDHT:     false,
		EnableTracker: false,
		DryRunWG:      true,
		AllowRelay:    true,
		LinkProbeIntv: 400 * time.Millisecond,
		PQRekeyIntv:   60 * time.Second,
	})
	waitUntil(t, 8*time.Second, "restarted nodeB2 connects via direct 1-RTT PQ with 0 bootstraps", func() bool {
		st := nodeB2.Status()
		if st.PQCachedPeers < 1 || st.PQHandshakes < 1 {
			return false
		}
		for _, p := range st.Peers {
			if p.PublicKey == nodeA.PublicKey().Base64() && p.PQState == "pq-1rtt" {
				return true
			}
		}
		return false
	})
	if stB2 := nodeB2.Status(); stB2.PQBootstraps != 0 {
		t.Fatalf("expected restarted nodeB2 with cached PK to perform 0 Phase 0 bootstraps, got %d", stB2.PQBootstraps)
	}

	// 5. Verify 32-byte PinnedPQKeys enforcement: Node C pins a WRONG 32-byte PQKeyID for 192.168.38.1 -> rejects Node A!
	wrongPin, _ := crypto.GeneratePSK()
	nodeC := startNode(t, ctx, Config{
		PSK:            psk,
		Hostname:       "pq-c-pinned",
		StateDir:       t.TempDir(),
		PinnedPQKeys:   map[string]string{"192.168.38.1": wrongPin.Base64()},
		ControlPort:    0,
		WGPort:         55822,
		PinnedIP:       "192.168.38.3",
		EnableDHT:      false,
		EnableTracker:  false,
		BootstrapPeers: []string{addrA},
		DryRunWG:       true,
		LinkProbeIntv:  400 * time.Millisecond,
	})
	// Wait until C completes PQ handshake with A, then verify 192.168.38.1 was REJECTED from C's registry!
	waitUntil(t, 8*time.Second, "nodeC reaches PQ handshake with nodeA", func() bool {
		return nodeC.Status().PQHandshakes >= 1
	})
	time.Sleep(400 * time.Millisecond)
	if b, ok := nodeC.Registry().GetByIP("192.168.38.1"); ok {
		t.Fatalf("nodeC should have rejected 192.168.38.1 due to 32-byte PQKeyID pin mismatch, but registered %+v", b)
	}
}

// TestLinkRecoveryRegressions_DefectsAtoE verifies all 5 link-recovery fixes (Defects A–E):
//   - Defect A: Dead non-nil directSession re-dials in gossipAndReconnect & refreshes controlEndpoint on MsgPeerExchange.
//   - Defect B: Receiving FrameDirectWG transitions to direct-nat WITH lastLinkSwitch & 15m directWGFailedUntil backoff (no 12s ping-pong).
//   - Defect C: WAN peer with peerBehindNAT=true stays in direct-nat (never blindly switches to unreachable :51820).
//   - Defect D: MsgRegister resets peerBehindNAT=false once src.Port matches remoteCtrlPort again.
//   - Defect E: Dead activeRelay immediately fails back to healthy direct/direct-nat bypassing cooldown/streak/bestRelayRTT==0.
func TestLinkRecoveryRegressions_DefectsAtoE(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		time.Sleep(120 * time.Millisecond)
	}()

	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}

	nodeA := startNode(t, ctx, Config{
		PSK:           psk,
		Hostname:      "reg-a",
		StateDir:      t.TempDir(),
		ControlPort:   0,
		WGPort:        56820,
		PinnedIP:      "192.168.38.1",
		EnableDHT:     false,
		EnableTracker: false,
		DryRunWG:      true,
		AllowRelay:    true,
		LinkProbeIntv: 500 * time.Millisecond,
	})
	addrA := fmt.Sprintf("127.0.0.1:%d", nodeA.ActualControlPort())

	nodeB := startNode(t, ctx, Config{
		PSK:            psk,
		Hostname:       "reg-b",
		StateDir:       t.TempDir(),
		ControlPort:    0,
		WGPort:         56821,
		PinnedIP:       "192.168.38.2",
		EnableDHT:      false,
		EnableTracker:  false,
		BootstrapPeers: []string{addrA},
		DryRunWG:       true,
		AllowRelay:     true,
		LinkProbeIntv:  500 * time.Millisecond,
	})

	waitUntil(t, 10*time.Second, "A and B complete PQ-1RTT handshake", func() bool {
		for _, p := range nodeB.Status().Peers {
			if p.PublicKey == nodeA.PublicKey().Base64() && p.PQState == "pq-1rtt" && p.DirectReachable {
				return true
			}
		}
		return false
	})

	// --- Defect A: Dead non-nil directSession refreshes endpoint from MsgPeerExchange & re-dials ---
	newNatEP := fmt.Sprintf("127.0.0.1:%d", nodeA.ActualControlPort())
	nodeB.mu.Lock()
	psA := nodeB.peers[nodeA.PublicKey()]
	oldIdx := psA.directSession.sess.LocalIndex
	psA.directSession.remoteAddr = &net.UDPAddr{IP: net.ParseIP("198.51.100.1"), Port: 44444}
	psA.controlEndpoint = "198.51.100.1:44444"
	psA.wanEndpoint = "198.51.100.1:44444"
	psA.lastDirectPong = time.Now().Add(-30 * time.Second)
	psA.directFailStreak = 4
	delete(nodeB.candidates, newNatEP)
	nodeB.mu.Unlock()

	nodeB.handleControlMsg(nodeA.PublicKey(), nil, crypto.Key{}, &ControlMsg{
		Type: MsgPeerExchange,
		Peers: []GossipPeer{{
			PublicKey:       nodeA.PublicKey().Base64(),
			IP:              "192.168.38.1",
			ControlEndpoint: newNatEP,
			WGPort:          56820,
			DirectReachable: true,
		}},
	})
	waitUntil(t, 5*time.Second, "Defect A: dead directSession refreshes endpoint and recovers via PQ-1RTT", func() bool {
		nodeB.mu.Lock()
		defer nodeB.mu.Unlock()
		ps := nodeB.peers[nodeA.PublicKey()]
		return ps.directSession != nil && ps.directSession.sess.LocalIndex != oldIdx && ps.controlEndpoint != "198.51.100.1:44444"
	})

	// --- Defect B: FrameDirectWG sets direct-nat + activeEndpoint + lastLinkSwitch + 15m directWGFailedUntil backoff ---
	wanAddr := &net.UDPAddr{IP: net.ParseIP("203.0.113.10"), Port: 51821}
	nodeB.mu.Lock()
	psA = nodeB.peers[nodeA.PublicKey()]
	origAddr := psA.directSession.remoteAddr
	origCtrl := psA.controlEndpoint
	psA.directSession.remoteAddr = wanAddr
	psA.controlEndpoint = wanAddr.String()
	psA.linkMode = "direct"
	psA.directWGFailedUntil = time.Time{}
	psA.lastLinkSwitch = time.Now().Add(-1 * time.Minute)
	beforeSwitchCount := psA.linkSwitchCount
	nodeB.mu.Unlock()

	nodeB.handleTransportFrame(nodeA.PublicKey(), wanAddr, crypto.Key{}, append([]byte{FrameDirectWG}, []byte("dummy-wg")...))

	nodeB.mu.Lock()
	psA = nodeB.peers[nodeA.PublicKey()]
	modeAfterB := psA.linkMode
	epAfterB := psA.activeEndpoint
	backoffAfterB := psA.directWGFailedUntil
	swAfterB := psA.linkSwitchCount
	lastSwAfterB := psA.lastLinkSwitch
	nodeB.mu.Unlock()

	if modeAfterB != "direct-nat" || !strings.HasPrefix(epAfterB, "127.0.0.1:") || swAfterB != beforeSwitchCount+1 ||
		time.Until(backoffAfterB) < 10*time.Minute || time.Since(lastSwAfterB) > 5*time.Second {
		t.Fatalf("Defect B regression: mode=%s ep=%s sw=%d backoff=%v lastSw=%v",
			modeAfterB, epAfterB, swAfterB, time.Until(backoffAfterB), time.Since(lastSwAfterB))
	}

	// --- Defect C: WAN peer with peerBehindNAT=true must NEVER blindly upgrade direct-nat -> :51820 ---
	nodeB.mu.Lock()
	psA = nodeB.peers[nodeA.PublicKey()]
	psA.linkMode = "direct-nat"
	psA.peerBehindNAT = true
	psA.directWGFailedUntil = time.Time{} // backoff expired
	psA.directOKStreak = 5
	psA.lastDirectPong = time.Now()
	psA.directFailStreak = 0
	psA.lastLinkSwitch = time.Now().Add(-1 * time.Minute)
	nodeB.mu.Unlock()

	nodeB.probeAndEvaluateLinks()

	nodeB.mu.Lock()
	modeAfterC := nodeB.peers[nodeA.PublicKey()].linkMode
	nodeB.mu.Unlock()
	if modeAfterC != "direct-nat" {
		t.Fatalf("Defect C regression: WAN NAT peer was switched out of direct-nat to %s", modeAfterC)
	}

	// --- Defect D: MsgRegister clears sticky peerBehindNAT when WAN src.Port == remoteCtrlPort ---
	nodeB.handleControlMsg(nodeA.PublicKey(), wanAddr, crypto.Key{}, &ControlMsg{
		Type:        MsgRegister,
		IP:          "192.168.38.1",
		Hostname:    "reg-a",
		WGPort:      56820,
		ControlPort: 51821, // matches wanAddr.Port!
	})
	nodeB.mu.Lock()
	behindAfterD := nodeB.peers[nodeA.PublicKey()].peerBehindNAT
	nodeB.mu.Unlock()
	if behindAfterD {
		t.Fatalf("Defect D regression: peerBehindNAT stayed true despite src.Port == remoteCtrlPort")
	}

	// --- Defect E: Dead activeRelay immediately falls back to healthy direct (ignoring streak/cooldown/bestRelayRTT==0) ---
	deadRelayPub, _, _ := crypto.GenerateKeyPair()
	nodeB.mu.Lock()
	psA = nodeB.peers[nodeA.PublicKey()]
	psA.directSession.remoteAddr = origAddr
	psA.controlEndpoint = origCtrl
	psA.linkMode = "relay"
	psA.activeRelay = deadRelayPub
	psA.directOKStreak = 0               // streak NOT met
	psA.lastLinkSwitch = time.Now()      // cooldown NOT passed
	psA.lastDirectPong = time.Now()      // direct IS healthy
	psA.directFailStreak = 0
	psA.directWGFailedUntil = time.Time{}
	psA.peerBehindNAT = false
	psA.relayCandidates = map[crypto.Key]relayCandidate{} // no healthy relay -> bestRelayRTT == 0
	nodeB.mu.Unlock()

	nodeB.probeAndEvaluateLinks()

	nodeB.mu.Lock()
	modeAfterE := nodeB.peers[nodeA.PublicKey()].linkMode
	relayAfterE := nodeB.peers[nodeA.PublicKey()].activeRelay
	nodeB.mu.Unlock()
	if modeAfterE != "direct" || !relayAfterE.IsZero() {
		t.Fatalf("Defect E regression: failed to exit dead relay immediately -> mode=%s relay=%s", modeAfterE, relayAfterE.Short())
	}
}

// TestStressHardening_HolePunchLoopProof_And_LostPQRespNoSplitBrain verifies:
// 1. MsgHolePunch never triggers a triangle forwarding amplification storm (strict 1-hop + legacy drop + rate limit).
// 2. WireGuard §6.1 two-stage responder activation: if PacketPQResp is lost on the wire, responder keeps its
//    existing active session and WGPairPSK intact (zero split-brain/blackhole), and only activates on first
//    authenticated PacketTransportData frame from the initiator.
func TestStressHardening_HolePunchLoopProof_And_LostPQRespNoSplitBrain(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}

	nodeA := startNode(t, ctx, Config{
		PSK:           psk,
		Hostname:      "hard-a",
		StateDir:      t.TempDir(),
		ControlPort:   0,
		WGPort:        57820,
		PinnedIP:      "192.168.38.1",
		EnableDHT:     false,
		EnableTracker: false,
		DryRunWG:      true,
		AllowRelay:    true,
		LinkProbeIntv: 500 * time.Millisecond,
		PQRekeyIntv:   60 * time.Second,
	})
	addrA := fmt.Sprintf("127.0.0.1:%d", nodeA.ActualControlPort())

	nodeB := startNode(t, ctx, Config{
		PSK:            psk,
		Hostname:       "hard-b",
		StateDir:       t.TempDir(),
		ControlPort:    0,
		WGPort:         57821,
		PinnedIP:       "192.168.38.2",
		EnableDHT:      false,
		EnableTracker:  false,
		BootstrapPeers: []string{addrA},
		DryRunWG:       true,
		AllowRelay:     true,
		LinkProbeIntv:  500 * time.Millisecond,
		PQRekeyIntv:    60 * time.Second,
	})

	nodeC := startNode(t, ctx, Config{
		PSK:            psk,
		Hostname:       "hard-c",
		StateDir:       t.TempDir(),
		ControlPort:    0,
		WGPort:         57822,
		PinnedIP:       "192.168.38.3",
		EnableDHT:      false,
		EnableTracker:  false,
		BootstrapPeers: []string{addrA},
		DryRunWG:       true,
		AllowRelay:     true,
		LinkProbeIntv:  500 * time.Millisecond,
		PQRekeyIntv:    60 * time.Second,
	})

	waitUntil(t, 10*time.Second, "3-node mesh PQ-1RTT full connectivity", func() bool {
		return len(nodeA.Status().Peers) == 2 && len(nodeB.Status().Peers) == 2 && len(nodeC.Status().Peers) == 2 &&
			nodeA.Status().PQHandshakes >= 2 && nodeB.Status().PQHandshakes >= 2 && nodeC.Status().PQHandshakes >= 2
	})

	// --- 1. HolePunch triangle loop test ---
	// Reset relay rate maps after initial bootstrap convergence, then send BOTH a new 1-hop relay request
	// AND a legacy unflagged MsgHolePunch; verify B forwards strictly once to C and neither C nor A re-forwards!
	for _, n := range []*Engine{nodeA, nodeB, nodeC} {
		n.mu.Lock()
		n.holePunchRelayRate = make(map[string]time.Time)
		n.mu.Unlock()
	}
	nodeA.sendControlToPeer(nodeB.PublicKey(), &ControlMsg{
		Type:              MsgHolePunch,
		TargetPubKey:      nodeC.PublicKey().Base64(),
		TargetEndpoint:    addrA,
		HolePunchRelayReq: true,
	})
	nodeA.sendControlToPeer(nodeB.PublicKey(), &ControlMsg{
		Type:           MsgHolePunch,
		TargetPubKey:   nodeC.PublicKey().Base64(),
		TargetEndpoint: addrA,
	})
	time.Sleep(400 * time.Millisecond)

	nodeA.mu.Lock()
	aRate := len(nodeA.holePunchRelayRate)
	nodeA.mu.Unlock()
	nodeB.mu.Lock()
	bRate := len(nodeB.holePunchRelayRate)
	nodeB.mu.Unlock()
	nodeC.mu.Lock()
	cRate := len(nodeC.holePunchRelayRate)
	nodeC.mu.Unlock()
	if bRate != 1 || cRate != 0 || aRate != 0 {
		t.Fatalf("MsgHolePunch loop detected! expected relay counts A=0 B=1 C=0, got A=%d B=%d C=%d", aRate, bRate, cRate)
	}

	// --- 2. Lost PacketPQResp split-brain protection test (WireGuard §6.1) ---
	nodeB.mu.Lock()
	psAonB := nodeB.peers[nodeA.PublicKey()]
	oldIdxOnB := psAonB.directSession.sess.LocalIndex
	oldPSKOnB := psAonB.wgPairPSK
	nodeB.mu.Unlock()

	cachedBOnA, ok := nodeA.PQKeyStore().GetByWGPub(nodeB.PublicKey())
	if !ok {
		t.Fatalf("nodeA missing cached PQ key for nodeB")
	}
	hsInit, pqInitPkt, err := crypto.NewPQInitiatorHandshake(nodeA.pqID, cachedBOnA, nodeA.netKeys, 777777)
	if err != nil {
		t.Fatalf("NewPQInitiatorHandshake: %v", err)
	}
	// Deliver PacketPQInit directly to nodeB's handler with src=nil so replyFn drops PacketPQResp (simulating wire loss!)
	nodeB.handleNoisePacket(nil, crypto.Key{}, crypto.Key{}, pqInitPkt)

	nodeB.mu.Lock()
	psAonB = nodeB.peers[nodeA.PublicKey()]
	afterLostIdx := psAonB.directSession.sess.LocalIndex
	afterLostPSK := psAonB.wgPairPSK
	var stagedAS *activeSession
	for _, as := range nodeB.sessionsByIdx {
		if as.pendingConfirm && as.sess.RemotePub == nodeA.PublicKey() {
			stagedAS = as
			break
		}
	}
	nodeB.mu.Unlock()

	if afterLostIdx != oldIdxOnB || afterLostPSK != oldPSKOnB {
		t.Fatalf("split-brain regression! Responder prematurely switched session/PSK before confirmation: idx %d->%d pskChanged=%v",
			oldIdxOnB, afterLostIdx, afterLostPSK != oldPSKOnB)
	}
	if stagedAS == nil {
		t.Fatalf("expected responder to stage new session with pendingConfirm=true in sessionsByIdx")
	}

	// Now verify a second handshake that completes full confirmation (PacketPQInit -> PacketPQResp -> TransportData) DOES promote & rotate PSK!
	_, msg2, err := func() (uint32, []byte, error) {
		// Create another valid initiator handshake and run responder through ConsumePQInitAndCreateResp to get msg2
		hs2, init2, err := crypto.NewPQInitiatorHandshake(nodeA.pqID, cachedBOnA, nodeA.netKeys, 777778)
		if err != nil {
			return 0, nil, err
		}
		resp2, respSess, _, err := crypto.ConsumePQInitAndCreateResp(nodeB.pqID, nodeB.pqStore, nodeB.netKeys, 888888, init2)
		if err != nil {
			return 0, nil, err
		}
		nodeB.mu.Lock()
		srcA := nodeB.peers[nodeA.PublicKey()].directSession.remoteAddr
		nodeB.mu.Unlock()
		nodeB.stageResponderSession(respSess, srcA, crypto.Key{})
		initSess, err := hs2.ConsumePQResp(resp2)
		if err != nil {
			return 0, nil, err
		}
		confirmFrame, _ := encodeControlFrame(&ControlMsg{Type: MsgPing, PingID: 99999})
		confirmPkt := initSess.Encrypt(confirmFrame)
		nodeB.handleNoisePacket(srcA, crypto.Key{}, crypto.Key{}, confirmPkt)
		_ = hsInit
		return respSess.LocalIndex, resp2, nil
	}()
	if err != nil || len(msg2) != crypto.PQRespSize {
		t.Fatalf("confirmation handshake failed: err=%v", err)
	}
	nodeB.mu.Lock()
	promotedIdx := nodeB.peers[nodeA.PublicKey()].directSession.sess.LocalIndex
	promotedPSK := nodeB.peers[nodeA.PublicKey()].wgPairPSK
	nodeB.mu.Unlock()
	if promotedIdx != 888888 || promotedPSK == oldPSKOnB {
		t.Fatalf("responder failed to promote confirmed PQ session: idx=%d (want 888888) pskRotated=%v", promotedIdx, promotedPSK != oldPSKOnB)
	}
}

// TestSingleLayerRawWG_DirectNAT_Relay_And_ConeNAT verifies:
// 1. Single-layer raw WireGuard direct-nat (0x0A, +1B, 0 double crypto) delivers valid WG datagrams
//    and silently drops spoofed packets from unauthenticated source addresses.
// 2. Single-layer raw WireGuard relay (0x0B -> 0x0C, +5B, 0 relay crypto) forwards valid WG datagrams
//    between B and C via Relay A with zero outer decryption/re-encryption.
// 3. Public node talking to WAN NAT peer omits unreachable <nat>:51820 (passive roaming),
//    and Cone NAT vs Symmetric NAT classification works accurately from multi-observer WG endpoints.
func TestSingleLayerRawWG_DirectNAT_Relay_And_ConeNAT(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}

	fakeWGB, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer fakeWGB.Close()
	fakeWGC, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer fakeWGC.Close()

	nodeA := startNode(t, ctx, Config{
		PSK:           psk,
		Hostname:      "sl-relay-a",
		StateDir:      t.TempDir(),
		ControlPort:   0,
		WGPort:        58820,
		PinnedIP:      "192.168.38.1",
		EnableDHT:     false,
		EnableTracker: false,
		DryRunWG:      true,
		AllowRelay:    true,
		LinkProbeIntv: 500 * time.Millisecond,
	})
	addrA := fmt.Sprintf("127.0.0.1:%d", nodeA.ActualControlPort())

	nodeB := startNode(t, ctx, Config{
		PSK:            psk,
		Hostname:       "sl-nat-b",
		StateDir:       t.TempDir(),
		ControlPort:    0,
		WGPort:         uint16(fakeWGB.LocalAddr().(*net.UDPAddr).Port),
		PinnedIP:       "192.168.38.2",
		EnableDHT:      false,
		EnableTracker:  false,
		BootstrapPeers: []string{addrA},
		DryRunWG:       true,
		DisableDirect:  true,
		AllowRelay:     true,
		LinkProbeIntv:  500 * time.Millisecond,
	})
	nodeC := startNode(t, ctx, Config{
		PSK:            psk,
		Hostname:       "sl-nat-c",
		StateDir:       t.TempDir(),
		ControlPort:    0,
		WGPort:         uint16(fakeWGC.LocalAddr().(*net.UDPAddr).Port),
		PinnedIP:       "192.168.38.3",
		EnableDHT:      false,
		EnableTracker:  false,
		BootstrapPeers: []string{addrA},
		DryRunWG:       true,
		DisableDirect:  true,
		AllowRelay:     true,
		LinkProbeIntv:  500 * time.Millisecond,
	})

	var bProxyForC string
	waitUntil(t, 12*time.Second, "B and C negotiate RawWGCap and relay via A", func() bool {
		var bReady, cReady bool
		for _, p := range nodeB.Status().Peers {
			if p.PublicKey == nodeC.PublicKey().Base64() && strings.HasPrefix(p.LinkMode, "relay:") && strings.HasPrefix(p.ActiveEndpoint, "127.0.0.1:") {
				bProxyForC = p.ActiveEndpoint
				bReady = true
			}
		}
		for _, p := range nodeC.Status().Peers {
			if p.PublicKey == nodeB.PublicKey().Base64() && strings.HasPrefix(p.LinkMode, "relay:") {
				cReady = true
			}
		}
		nodeB.mu.Lock()
		capC := nodeB.peers[nodeC.PublicKey()] != nil && nodeB.peers[nodeC.PublicKey()].rawWGCap
		capA := nodeB.peers[nodeA.PublicKey()] != nil && nodeB.peers[nodeA.PublicKey()].rawWGCap
		nodeB.mu.Unlock()
		return bReady && cReady && capC && capA
	})

	// 1. Construct a valid WireGuard Transport Data packet (type=4, len>=32) -> must traverse 1-layer 0x0B -> 0x0C!
	wgTransportPkt := make([]byte, 48)
	wgTransportPkt[0] = 4 // WireGuard Transport Data
	copy(wgTransportPkt[16:], []byte("SINGLE-LAYER-WG-RELAY-TEST-OK!!"))

	cDone := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 1024)
		_ = fakeWGC.SetReadDeadline(time.Now().Add(4 * time.Second))
		n, src, err := fakeWGC.ReadFromUDP(buf)
		if err != nil {
			cDone <- nil
			return
		}
		got := append([]byte(nil), buf[:n]...)
		// Echo back a valid WG Transport Data packet
		reply := make([]byte, 48)
		reply[0] = 4
		copy(reply[16:], []byte("SINGLE-LAYER-WG-REPLY-BACK-OK!!"))
		_, _ = fakeWGC.WriteToUDP(reply, src)
		cDone <- got
	}()

	proxyAddr, _ := net.ResolveUDPAddr("udp4", bProxyForC)
	if _, err := fakeWGB.WriteToUDP(wgTransportPkt, proxyAddr); err != nil {
		t.Fatal(err)
	}
	gotC := <-cDone
	if string(gotC) != string(wgTransportPkt) {
		t.Fatalf("1-layer raw relay B->A->C failed: got %x want %x", gotC, wgTransportPkt)
	}
	buf := make([]byte, 1024)
	_ = fakeWGB.SetReadDeadline(time.Now().Add(4 * time.Second))
	n, _, err := fakeWGB.ReadFromUDP(buf)
	if err != nil || !strings.Contains(string(buf[:n]), "SINGLE-LAYER-WG-REPLY-BACK-OK!!") {
		t.Fatalf("1-layer raw relay C->A->B reply failed: err=%v got=%q", err, string(buf[:n]))
	}
	if nodeA.Status().RelayForwardedPkts < 2 {
		t.Fatalf("expected relay A to forward >=2 single-layer packets, got %d", nodeA.Status().RelayForwardedPkts)
	}

	// 2. Verify unauthenticated spoofed 0x0A packet is silently dropped
	beforeRx := nodeB.Status().RelayRxPackets
	spoofSrc := &net.UDPAddr{IP: net.ParseIP("198.51.100.99"), Port: 12345}
	nodeB.handleRawDirectWG(spoofSrc, wgTransportPkt)
	if nodeB.Status().RelayRxPackets != beforeRx {
		t.Fatalf("spoofed unauthenticated 0x0A packet must be silently dropped")
	}

	// 3. Verify Public->NAT passive roaming omits unreachable <nat>:51820 AND Cone vs Symmetric NAT detection
	obs1, _, _ := crypto.GenerateKeyPair()
	obs2, _, _ := crypto.GenerateKeyPair()
	portA := nodeA.ActualControlPort()
	nodeA.mu.Lock()
	psB := nodeA.peers[nodeB.PublicKey()]
	psB.directSession.remoteAddr = &net.UDPAddr{IP: net.ParseIP("192.0.2.41"), Port: 5581}
	psB.controlEndpoint = "192.0.2.41:5581"
	psB.peerBehindNAT = true
	nodeA.observedEndpoint = fmt.Sprintf("203.0.113.10:%d", portA) // public non-NAT
	epPublicToNAT := nodeA.computeDirectWGEndpointLocked(psB)
	nodeA.mu.Unlock()

	// Cone NAT: two observers see same external :51820 port
	nodeB.mu.Lock()
	nodeB.recordSelfObservedWGEPLocked(obs1, "192.0.2.41:41234")
	nodeB.recordSelfObservedWGEPLocked(obs2, "192.0.2.41:41234")
	coneSym := nodeB.selfWGSymmetricNAT
	coneEP := nodeB.selfObservedWGEP
	nodeB.mu.Unlock()

	// Symmetric NAT: two observers see different external :51820 ports
	nodeC.mu.Lock()
	nodeC.recordSelfObservedWGEPLocked(obs1, "203.0.113.55:12968")
	nodeC.recordSelfObservedWGEPLocked(obs2, "203.0.113.55:12992")
	symFlag := nodeC.selfWGSymmetricNAT
	symEP := nodeC.selfObservedWGEP
	nodeC.mu.Unlock()

	if epPublicToNAT != "" {
		t.Fatalf("public node must omit Endpoint for WAN NAT peer (passive roaming), got %q", epPublicToNAT)
	}
	if coneSym || coneEP != "192.0.2.41:41234" {
		t.Fatalf("Cone NAT detection failed: sym=%v ep=%q", coneSym, coneEP)
	}
	if !symFlag || symEP != "" {
		t.Fatalf("Symmetric NAT detection failed: sym=%v ep=%q", symFlag, symEP)
	}
}

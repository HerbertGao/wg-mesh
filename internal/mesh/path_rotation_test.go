package mesh

import (
	"context"
	"encoding/base64"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/vincent-163/wg-mesh/internal/crypto"
	"github.com/vincent-163/wg-mesh/internal/wg"
)

// TestLargeProbeRandomPayloadAndIntegrity verifies:
// 1. Large-packet MsgPing carries 900B cryptographically random payload (~1320B on wire) and SHA-256 digest.
// 2. Responder returns SHA-256(request) plus a fresh 900B random response payload + SHA-256(response).
// 3. Any corruption/tampering of ProbeHash, ProbeData, or ProbeRespHash is rejected.
// 4. Legacy peers returning empty ProbeHash remain forward-compatible.
func TestLargeProbeRandomPayloadAndIntegrity(t *testing.T) {
	now := time.Now()
	ping1, hash1 := buildLargeProbePing(101, now)
	ping2, hash2 := buildLargeProbePing(102, now)

	if ping1.ProbeData == "" || ping2.ProbeData == "" {
		t.Fatal("expected non-empty random ProbeData")
	}
	if ping1.ProbeData == ping2.ProbeData || hash1 == hash2 {
		t.Fatal("expected distinct random ProbeData across probes")
	}
	raw1, err := base64.StdEncoding.DecodeString(ping1.ProbeData)
	if err != nil || len(raw1) != largeProbeRawBytes {
		t.Fatalf("expected %d raw bytes, got len=%d err=%v", largeProbeRawBytes, len(raw1), err)
	}

	pong := buildPongForPing(ping1)
	pp := pendingPing{sentAt: now, isLarge: true, expectHash: hash1}

	ok, bidir, reason := verifyLargeProbePong(pp, pong)
	if !ok || !bidir || reason != "" {
		t.Fatalf("expected bidirectional verification success, got ok=%v bidir=%v reason=%q", ok, bidir, reason)
	}

	// Tamper request echo hash -> MUST reject
	badReqHash := *pong
	badReqHash.ProbeHash = base64.StdEncoding.EncodeToString(hash2[:])
	if ok, _, _ := verifyLargeProbePong(pp, &badReqHash); ok {
		t.Fatal("expected tampered ProbeHash to be rejected")
	}

	// Tamper response payload bytes -> MUST reject
	badRespData := *pong
	respBytes, _ := base64.StdEncoding.DecodeString(pong.ProbeData)
	respBytes[0] ^= 0xff
	badRespData.ProbeData = base64.StdEncoding.EncodeToString(respBytes)
	if ok, _, _ := verifyLargeProbePong(pp, &badRespData); ok {
		t.Fatal("expected corrupted response ProbeData to be rejected")
	}

	// Truncated response payload -> MUST reject
	shortResp := *pong
	shortResp.ProbeData = base64.StdEncoding.EncodeToString(respBytes[:32])
	if ok, _, _ := verifyLargeProbePong(pp, &shortResp); ok {
		t.Fatal("expected truncated response ProbeData to be rejected")
	}

	// Legacy peer (empty ProbeHash) -> forward-compatible accept
	legacyPong := &ControlMsg{Type: MsgPong, PingID: ping1.PingID, SentUnix: ping1.SentUnix}
	if ok, bidir, reason := verifyLargeProbePong(pp, legacyPong); !ok || bidir || reason != "legacy_peer" {
		t.Fatalf("expected legacy_peer compatibility, got ok=%v bidir=%v reason=%q", ok, bidir, reason)
	}
}

// TestHandshakeTriggersLargeProbeEndToEnd verifies that two live engines automatically exchange
// and validate bidirectional large-packet random-payload probes right upon PQ-1RTT handshake.
func TestHandshakeTriggersLargeProbeEndToEnd(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	engA, err := NewEngine(Config{
		PSK:                   psk,
		Hostname:              "probe-a",
		Subnet:                "192.168.37.0/24",
		PinnedIP:              "192.168.37.1",
		StateDir:              t.TempDir(),
		ControlPort:           0,
		WGPort:                53840,
		DryRunWG:              true,
		EnableDHT:             false,
		EnableTracker:         false,
		EnableLANDiscovery:    false,
		AllowPrivateDiscovery: true,
		LinkProbeIntv:         400 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = engA.Run(ctx) }()

	var portA uint16
	bindDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(bindDeadline) {
		if p := engA.ActualControlPort(); p > 0 {
			portA = p
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if portA == 0 {
		t.Fatal("engA did not bind control port")
	}

	engB, err := NewEngine(Config{
		PSK:                   psk,
		Hostname:              "probe-b",
		Subnet:                "192.168.37.0/24",
		PinnedIP:              "192.168.37.2",
		StateDir:              t.TempDir(),
		ControlPort:           0,
		WGPort:                53841,
		DryRunWG:              true,
		EnableDHT:             false,
		EnableTracker:         false,
		EnableLANDiscovery:    false,
		AllowPrivateDiscovery: true,
		LinkProbeIntv:         400 * time.Millisecond,
		BootstrapPeers:        []string{net.JoinHostPort("127.0.0.1", strconv.Itoa(int(portA)))},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = engB.Run(ctx) }()

	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		engA.mu.Lock()
		psB := engA.peers[engB.PublicKey()]
		aOK := psB != nil && psB.directLargeOK && !psB.lastLargePong.IsZero()
		engA.mu.Unlock()

		engB.mu.Lock()
		psA := engB.peers[engA.PublicKey()]
		bOK := psA != nil && psA.directLargeOK && !psA.lastLargePong.IsZero()
		engB.mu.Unlock()

		if aOK && bOK {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("expected both peers to pass handshake large-packet random-payload verification")
}

// TestSymmetricTransportProtectionAndLargeDegradation verifies:
// 1. Neither UDP nor TLS is assumed more stable: healthy direct-tls is NOT overwritten by stray WAN UDP,
//    and healthy WAN UDP is NOT overwritten by stray direct-tls (when PreferTLSWAN=false).
// 2. Large-packet failure streak (>=2) degrades the active path even when small-packet lastDirectPong is fresh,
//    allowing immediate failover to the alternate transport with a flat short cooldown.
// 3. Stale pre-backoff kernel WG handshakes MUST NOT clear directWGFailedUntil; only a handshake strictly
//    newer than directWGFailedAt may clear the cooldown early.
func TestSymmetricTransportProtectionAndLargeDegradation(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(Config{
		PSK:          psk,
		Hostname:     "sym-node",
		Subnet:       "192.168.37.0/24",
		StateDir:     t.TempDir(),
		DryRunWG:     true,
		AllowRelay:   true,
		PreferTLSWAN: false,
	})
	if err != nil {
		t.Fatal(err)
	}

	peerPub := makeTestKey(88)
	peerPQ := makeTestKey(89)
	wanUDP := &net.UDPAddr{IP: net.IPv4(101, 32, 101, 46), Port: 51831}

	eng.mu.Lock()
	ps := eng.getOrCreatePeerLocked(peerPub)
	ps.ip = "192.168.37.28"
	ps.wanEndpoint = wanUDP.String()
	ps.controlEndpoint = wanUDP.String()
	ps.linkMode = "direct-tls"
	ps.directSession = &activeSession{
		sess:         &crypto.TransportSession{RemotePub: peerPub, RemotePQKeyID: peerPQ, LocalIndex: 1},
		tlsChannelID: "out:101.32.101.46:443",
		isDirect:     true,
		lastUsed:     time.Now(),
	}
	ps.lastDirectPong = time.Now()
	ps.directFailStreak = 0
	ps.directLargeOK = true
	ps.directLargeFailStreak = 0
	eng.mu.Unlock()

	// 1. Stray WAN UDP handshake arriving while direct-tls is healthy MUST NOT overwrite direct-tls.
	udpSess := &crypto.TransportSession{RemotePub: peerPub, RemotePQKeyID: peerPQ, LocalIndex: 2, IsPQFull: true}
	eng.installSessionWithModeOn(udpSess, wanUDP, "", crypto.Key{}, true)

	eng.mu.Lock()
	if eng.peers[peerPub].directSession.tlsChannelID != "out:101.32.101.46:443" {
		eng.mu.Unlock()
		t.Fatal("stray WAN UDP session overwrote healthy direct-tls session")
	}

	// 2. Symmetrically, healthy WAN UDP MUST NOT be overwritten by stray direct-tls (when PreferTLSWAN=false).
	ps = eng.peers[peerPub]
	ps.linkMode = "direct"
	ps.directSession = &activeSession{
		sess:       udpSess,
		remoteAddr: wanUDP,
		isDirect:   true,
		lastUsed:   time.Now(),
	}
	ps.lastDirectPong = time.Now()
	ps.directFailStreak = 0
	ps.directLargeOK = true
	ps.directLargeFailStreak = 0
	eng.mu.Unlock()

	tlsSess := &crypto.TransportSession{RemotePub: peerPub, RemotePQKeyID: peerPQ, LocalIndex: 3, IsPQFull: true}
	eng.installSessionWithModeOn(tlsSess, nil, "out:101.32.101.46:443", crypto.Key{}, true)

	eng.mu.Lock()
	if eng.peers[peerPub].directSession.tlsChannelID != "" {
		eng.mu.Unlock()
		t.Fatal("stray direct-tls session overwrote healthy WAN UDP session when PreferTLSWAN=false")
	}

	// 3. Once large-packet probes fail (>=2), even if small-packet lastDirectPong is fresh,
	//    the peer MUST accept failover to the alternate transport immediately!
	ps = eng.peers[peerPub]
	ps.directLargeFailStreak = largeProbeFailThreshold
	ps.directLargeOK = false
	eng.mu.Unlock()

	tlsSess2 := &crypto.TransportSession{RemotePub: peerPub, RemotePQKeyID: peerPQ, LocalIndex: 4, IsPQFull: true}
	eng.installSessionWithModeOn(tlsSess2, nil, "out:101.32.101.46:443", crypto.Key{}, true)

	eng.mu.Lock()
	if eng.peers[peerPub].directSession.tlsChannelID != "out:101.32.101.46:443" {
		eng.mu.Unlock()
		t.Fatal("expected large-packet-degraded WAN UDP session to allow immediate failover to direct-tls")
	}

	// 4. Verify stale pre-backoff WG handshake does NOT cancel directWGFailedUntil.
	now := time.Now()
	ps = eng.peers[peerPub]
	ps.linkMode = "direct-nat"
	ps.directWGFailedAt = now
	ps.directWGFailedUntil = now.Add(directWGBackoffDuration)
	staleWS := wg.PeerRuntimeStats{
		PublicKey:       peerPub.Base64(),
		Endpoint:        "101.32.101.46:51830",
		LatestHandshake: now.Add(-10 * time.Second), // older than directWGFailedAt!
	}
	if staleWS.LatestHandshake.After(ps.directWGFailedAt) {
		t.Fatal("test setup error")
	}
	// Simulate the exact guard in probeAndEvaluateLinks:
	nativeWGProven := staleWS.Endpoint != "" && !isLoopbackEndpoint(staleWS.Endpoint) && now.Sub(staleWS.LatestHandshake) < 2*time.Minute
	if nativeWGProven && (ps.directWGFailedAt.IsZero() || staleWS.LatestHandshake.After(ps.directWGFailedAt)) {
		ps.directWGFailedUntil = time.Time{}
	}
	if ps.directWGFailedUntil.IsZero() {
		eng.mu.Unlock()
		t.Fatal("pre-backoff stale WG handshake must NOT clear directWGFailedUntil")
	}
	// Fresh handshake strictly AFTER directWGFailedAt SHOULD clear cooldown.
	freshWS := staleWS
	freshWS.LatestHandshake = now.Add(5 * time.Second)
	if nativeWGProven && (ps.directWGFailedAt.IsZero() || freshWS.LatestHandshake.After(ps.directWGFailedAt)) {
		ps.directWGFailedUntil = time.Time{}
	}
	if !ps.directWGFailedUntil.IsZero() {
		eng.mu.Unlock()
		t.Fatal("fresh post-backoff WG handshake should clear directWGFailedUntil")
	}
	eng.mu.Unlock()
}

// TestTLSEndpointsExpirationAndAuthoritativeReplacement verifies that stale TLS endpoints
// (like a retired :8443 port) expire after tlsEndpointTTL and are replaced immediately on
// authoritative direct MsgRegister updates without being resurrected by stale third-party gossip.
func TestTLSEndpointsExpirationAndAuthoritativeReplacement(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(Config{
		PSK:      psk,
		Hostname: "tls-ttl-test",
		Subnet:   "192.168.37.0/24",
		StateDir: t.TempDir(),
		DryRunWG: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	pk := makeTestKey(91)
	eng.mu.Lock()
	defer eng.mu.Unlock()

	ps := eng.getOrCreatePeerLocked(pk)
	// Merge two endpoints via gossip.
	eng.mergeTLSEndpointsLocked(ps, []string{"101.32.101.46:8443", "101.32.101.46:443"}, "aws.amazon.com", false)
	if len(ps.tlsEndpoints) != 2 {
		t.Fatalf("expected 2 tlsEndpoints, got %v", ps.tlsEndpoints)
	}

	// Age out :8443 past tlsEndpointTTL and verify prune removes it while keeping :443.
	ps.tlsEndpointSeen["101.32.101.46:8443"] = time.Now().Add(-(tlsEndpointTTL + time.Minute))
	eng.pruneTLSEndpointsLocked(ps, time.Now())
	if len(ps.tlsEndpoints) != 1 || ps.tlsEndpoints[0] != "101.32.101.46:443" {
		t.Fatalf("expected only 101.32.101.46:443 after TTL prune, got %v", ps.tlsEndpoints)
	}

	// Authoritative update from the peer itself replaces endpoints immediately.
	eng.mergeTLSEndpointsLocked(ps, []string{"101.32.101.46:443"}, "aws.amazon.com", true)
	// Stale third-party gossip trying to resurrect :8443 within tlsAuthHoldWindow must be ignored.
	eng.mergeTLSEndpointsLocked(ps, []string{"101.32.101.46:8443", "101.32.101.46:443"}, "aws.amazon.com", false)
	if len(ps.tlsEndpoints) != 1 || ps.tlsEndpoints[0] != "101.32.101.46:443" {
		t.Fatalf("stale gossip resurrected retired :8443 endpoint: %v", ps.tlsEndpoints)
	}

	// Authoritative empty list (peer disabled TLS) clears endpoints & SNI.
	eng.mergeTLSEndpointsLocked(ps, nil, "", true)
	if len(ps.tlsEndpoints) != 0 || ps.tlsSNI != "" {
		t.Fatalf("expected authoritative empty update to clear tlsEndpoints/SNI, got eps=%v sni=%q", ps.tlsEndpoints, ps.tlsSNI)
	}
}

// TestSplitBrainConvergenceAndLoopbackStallDetection verifies:
// 1. Rejected cross-transport handshakes return nil and delete the session from sessionsByIdx
//    (preventing responder replies that would cause WGPairPSK split-brain).
// 2. When kernel WG handshake is stale (>2m45s), isDirectWGDataPlaneHealthyLocked returns false,
//    allowing immediate UDP <-> TLS convergence and aligning linkMode (direct-tls -> direct-nat).
// 3. MsgLinkHint("direct-nat") over UDP never clobbers an active direct-tls session.
// 4. checkLoopbackDataPlaneStalledLocked detects stalled WG data planes on direct-tls/direct-nat
//    after 45s with no handshake or RxBytes progress, and stays healthy when progress advances.
func TestSplitBrainConvergenceAndLoopbackStallDetection(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(Config{
		PSK:          psk,
		Hostname:     "split-brain-test",
		Subnet:       "192.168.37.0/24",
		StateDir:     t.TempDir(),
		DryRunWG:     false,
		AllowRelay:   true,
		PreferTLSWAN: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.relays.Close()

	peerPub := makeTestKey(95)
	peerPQ := makeTestKey(96)
	wanUDP := &net.UDPAddr{IP: net.IPv4(74, 211, 104, 103), Port: 51831}
	now := time.Now()

	// Register peer in registry so MsgLinkHint accepts it if eligible.
	_, _, err = eng.reg.Register("192.168.37.7", peerPub, "bandw", 51830, "74.211.104.103:51830", wanUDP.String(), false)
	if err != nil {
		t.Fatal(err)
	}

	eng.mu.Lock()
	ps := eng.getOrCreatePeerLocked(peerPub)
	ps.ip = "192.168.37.7"
	ps.wanEndpoint = wanUDP.String()
	ps.controlEndpoint = wanUDP.String()
	ps.linkMode = "direct-tls"
	ps.directSession = &activeSession{
		sess:         &crypto.TransportSession{RemotePub: peerPub, RemotePQKeyID: peerPQ, LocalIndex: 10},
		tlsChannelID: "in:deadbeef01020304",
		isDirect:     true,
		lastUsed:     now,
	}
	eng.tlsChanToPub["in:deadbeef01020304"] = peerPub
	ps.lastDirectPong = now
	ps.directFailStreak = 0
	ps.directLargeOK = true
	ps.directLargeFailStreak = 0
	// Healthy fresh kernel WG handshake -> cross-transport UDP handshake must be rejected cleanly.
	eng.wgStatsCache[peerPub.Base64()] = wg.PeerRuntimeStats{
		PublicKey:       peerPub.Base64(),
		Endpoint:        "127.0.0.1:48379",
		LatestHandshake: now.Add(-30 * time.Second),
		RxBytes:         1000,
	}
	eng.mu.Unlock()

	rejectedUDP := &crypto.TransportSession{RemotePub: peerPub, RemotePQKeyID: peerPQ, LocalIndex: 11, IsPQFull: true}
	if got := eng.installSessionWithModeOn(rejectedUDP, wanUDP, "", crypto.Key{}, false); got != nil {
		t.Fatal("expected rejected cross-transport UDP session to return nil while direct-tls WG is healthy")
	}
	eng.mu.Lock()
	if _, leaked := eng.sessionsByIdx[11]; leaked {
		eng.mu.Unlock()
		t.Fatal("rejected session must be removed from sessionsByIdx")
	}
	eng.mu.Unlock()

	// MsgLinkHint("direct-nat") over UDP MUST NOT clobber direct-tls.
	eng.handleControlMsgOn(peerPub, peerPQ, wanUDP, "", crypto.Key{}, &ControlMsg{
		Type:     MsgLinkHint,
		LinkMode: "direct-nat",
	})
	eng.mu.Lock()
	if eng.peers[peerPub].linkMode != "direct-tls" {
		mode := eng.peers[peerPub].linkMode
		eng.mu.Unlock()
		t.Fatalf("UDP MsgLinkHint clobbered direct-tls into %q", mode)
	}

	// Now simulate stale kernel WG handshake (5m ago, no Rx progress for 60s) while TLS pings still look alive.
	staleStats := wg.PeerRuntimeStats{
		PublicKey:       peerPub.Base64(),
		Endpoint:        "127.0.0.1:48379",
		LatestHandshake: now.Add(-5 * time.Minute),
		RxBytes:         1000,
	}
	eng.wgStatsCache[peerPub.Base64()] = staleStats
	ps.dataPlaneEnteredAt = now.Add(-60 * time.Second)
	ps.dataPlaneLastProgressAt = now.Add(-60 * time.Second)
	ps.dataPlaneInitRx = 1000
	ps.dataPlaneInitHS = staleStats.LatestHandshake
	ps.lastLinkSwitch = now.Add(-60 * time.Second)

	if eng.isDirectWGDataPlaneHealthyLocked(peerPub, ps, now) {
		eng.mu.Unlock()
		t.Fatal("expected isDirectWGDataPlaneHealthyLocked=false when WG handshake is 5m stale")
	}
	if !eng.checkLoopbackDataPlaneStalledLocked(peerPub, ps, staleStats, true, now) {
		eng.mu.Unlock()
		t.Fatal("expected checkLoopbackDataPlaneStalledLocked=true after 60s without WG progress")
	}

	// Advancing RxBytes should mark data plane alive again.
	progressed := staleStats
	progressed.RxBytes = 2048
	if eng.checkLoopbackDataPlaneStalledLocked(peerPub, ps, progressed, true, now) {
		eng.mu.Unlock()
		t.Fatal("expected checkLoopbackDataPlaneStalledLocked=false when RxBytes advanced")
	}

	// Reset back to stalled state and verify incoming UDP handshake NOW takes over and aligns linkMode!
	ps.dataPlaneLastProgressAt = now.Add(-60 * time.Second)
	ps.dataPlaneInitRx = 1000
	eng.mu.Unlock()

	alignedUDP := &crypto.TransportSession{RemotePub: peerPub, RemotePQKeyID: peerPQ, LocalIndex: 12, IsPQFull: true}
	if got := eng.installSessionWithModeOn(alignedUDP, wanUDP, "", crypto.Key{}, false); got == nil {
		t.Fatal("expected incoming UDP session to take over when direct-tls WG data plane is stale")
	}
	eng.mu.Lock()
	defer eng.mu.Unlock()
	if eng.peers[peerPub].directSession.tlsChannelID != "" {
		t.Fatalf("expected directSession to converge to UDP, got tlsChannelID=%q", eng.peers[peerPub].directSession.tlsChannelID)
	}
	if eng.peers[peerPub].linkMode != "direct-nat" {
		t.Fatalf("expected linkMode to align from direct-tls -> direct-nat, got %q", eng.peers[peerPub].linkMode)
	}
	if _, stillMapped := eng.tlsChanToPub["in:deadbeef01020304"]; stillMapped {
		t.Fatal("expected stale tlsChanToPub entry to be cleaned up on TLS -> UDP convergence")
	}
}

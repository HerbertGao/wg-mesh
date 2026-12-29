package mesh

import (
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/vincent-163/wg-mesh/internal/crypto"
)

// TestRelayedPeerDoesNotStormPQ1RTTOnAgedDirectSession verifies the root cause fix for the
// 16-second infinite relayed Classic McEliece PQ-1RTT handshake storm:
// When a peer is operating in healthy relay mode and still holds an old/expired directSession
// from >15m ago, probeAndEvaluateLinks MUST measure rekey age against the active relayedSession
// (NOT the dead directSession), so periodicRekeyDue stays false after a fresh relayed handshake.
func TestRelayedPeerDoesNotStormPQ1RTTOnAgedDirectSession(t *testing.T) {
	eng, err := NewEngine(Config{
		PSK:           makeTestKey(200),
		StateDir:      t.TempDir(),
		DryRunWG:      true,
		EnableDHT:     false,
		EnableTracker: false,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	defer eng.wgMgr.Close()
	now := time.Now()

	relayPub := makeTestKey(201)
	relayPQ := makeTestKey(202)
	peerPriv, peerPub, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	peerID, err := crypto.GeneratePQIdentity(peerPriv, peerPub)
	if err != nil {
		t.Fatalf("GeneratePQIdentity: %v", err)
	}
	peerPQ := peerID.PQKeyID

	// Make local PQKeyID strictly smaller so local would initiate periodic rekey if due.
	eng.pqID.PQKeyID = crypto.Key{}
	eng.pqID.PQKeyID[0] = 0x00
	if peerPQ[0] == 0x00 {
		eng.pqID.PQKeyID[0] = 0x00
	}

	// Register healthy direct relay
	rSess := &crypto.TransportSession{
		RemotePub: relayPub, RemotePQKeyID: relayPQ, LocalIndex: 7001, IsPQFull: true, CreatedAt: now,
	}
	eng.peers[relayPub] = &peerState{
		pubKey:         relayPub,
		pqKeyID:        relayPQ,
		ip:             "192.168.37.9",
		directSession:  &activeSession{sess: rSess, remoteAddr: &net.UDPAddr{IP: net.ParseIP("59.110.138.44"), Port: 51831}, isDirect: true, lastUsed: now},
		lastDirectPong: now,
		directRTTMs:    30,
		lastSeen:       now,
		linkMode:       "direct",
	}

	// Register peer in healthy relay mode, with a FRESH relayedSession (1m old)
	// AND a STALE/DEAD directSession from 20m ago (past DefaultSessionMaxLifetime!).
	staleDirectSess := &crypto.TransportSession{
		RemotePub: peerPub, RemotePQKeyID: peerPQ, LocalIndex: 7002, IsPQFull: true,
		CreatedAt: now.Add(-20 * time.Minute),
	}
	freshRelayedSess := &crypto.TransportSession{
		RemotePub: peerPub, RemotePQKeyID: peerPQ, LocalIndex: 7003, IsPQFull: true,
		CreatedAt: now.Add(-1 * time.Minute),
	}
	eng.peers[peerPub] = &peerState{
		pubKey:           peerPub,
		pqKeyID:          peerPQ,
		ip:               "192.168.37.2",
		directSession:    &activeSession{sess: staleDirectSess, remoteAddr: &net.UDPAddr{IP: net.ParseIP("180.173.121.243"), Port: 51831}, isDirect: true, lastUsed: now.Add(-20 * time.Minute)},
		lastDirectPong:   now.Add(-20 * time.Minute),
		directFailStreak: 5,
		relayedSession:   &activeSession{sess: freshRelayedSess, viaRelay: relayPub, isDirect: false, lastUsed: now},
		relayCandidates: map[crypto.Key]relayCandidate{
			relayPub: {rttMs: 35, lastSeen: now},
		},
		linkMode:    "relay",
		activeRelay: relayPub,
		lastPQRekey: now.Add(-1 * time.Minute),
		lastSeen:    now,
	}
	// Put peer in PQ cache so rekey path would fire if periodicRekeyDue were wrongly true.
	if _, err := eng.pqStore.Put(peerPQ, peerPub, peerID.PKBytes); err != nil {
		t.Fatalf("pqStore.Put: %v", err)
	}

	eng.probeAndEvaluateLinks()

	eng.mu.Lock()
	attemptAt := eng.peers[peerPub].lastPQRekeyAttempt
	eng.mu.Unlock()
	if !attemptAt.IsZero() {
		t.Fatalf("dead/aged directSession must NOT trigger relayed PQ-1RTT rekey storm; got lastPQRekeyAttempt=%v", attemptAt)
	}

	// cleanupExpired must also prune the expired directSession cleanly.
	eng.cleanupExpired()
	eng.mu.Lock()
	ds := eng.peers[peerPub].directSession
	rs := eng.peers[peerPub].relayedSession
	eng.mu.Unlock()
	if ds != nil {
		t.Fatalf("expected cleanupExpired to clear expired directSession, still present")
	}
	if rs == nil {
		t.Fatalf("expected fresh relayedSession to be preserved by cleanupExpired")
	}
}

// TestPowerSaveModeMinimalHandshakeNoRelayAndRemoteThrottle verifies:
//  1. PowerSave mode forces AllowRelay=false, DHT=false, Tracker=false, LANDiscovery=false, TLSDataLanes=1, ProbeIntv=30s.
//  2. Local LSA in PowerSave mode advertises AllowRelay=false and ZERO relay edges.
//  3. Probe-interval-scaled health timeout keeps direct paths healthy across 30s intervals (no 20s false timeout flap!).
//  4. Idle PowerSave peers & long-offline peers get PersistentKeepalive=0 in WireGuard config,
//     while active WG data flips PersistentKeepalive to 45s.
//  5. Remote normal servers throttle control pings toward peerPowerSave peers to 30s and skip periodic large probes.
func TestPowerSaveModeMinimalHandshakeNoRelayAndRemoteThrottle(t *testing.T) {
	cfg := Config{
		PSK:        makeTestKey(210),
		StateDir:   t.TempDir(),
		DryRunWG:   true,
		AllowRelay: true,
		EnableDHT:  true,
		EnableTracker: true,
		EnableLANDiscovery: true,
		PowerSave:  true,
	}
	eng, err := NewEngine(cfg)
	if err != nil {
		t.Fatalf("NewEngine(PowerSave): %v", err)
	}
	defer eng.wgMgr.Close()

	if eng.cfg.AllowRelay || eng.cfg.EnableDHT || eng.cfg.EnableTracker || eng.cfg.EnableLANDiscovery {
		t.Fatalf("PowerSave must disable relay/DHT/tracker/LAN discovery: got relay=%v dht=%v tracker=%v lan=%v",
			eng.cfg.AllowRelay, eng.cfg.EnableDHT, eng.cfg.EnableTracker, eng.cfg.EnableLANDiscovery)
	}
	if eng.cfg.LinkProbeIntv != powerSaveDefaultProbeIntv {
		t.Fatalf("expected PowerSave LinkProbeIntv=%v, got %v", powerSaveDefaultProbeIntv, eng.cfg.LinkProbeIntv)
	}
	if eng.cfg.TLSDataLanes != 1 {
		t.Fatalf("expected PowerSave TLSDataLanes=1, got %d", eng.cfg.TLSDataLanes)
	}
	if reg := eng.buildRegisterMsg(nil); !reg.PowerSave {
		t.Fatalf("expected buildRegisterMsg to advertise PowerSave=true")
	}

	now := time.Now()
	peerPub := makeTestKey(211)
	peerPQ := makeTestKey(212)
	sess := &crypto.TransportSession{
		RemotePub: peerPub, RemotePQKeyID: peerPQ, LocalIndex: 7101, IsPQFull: true, CreatedAt: now,
	}
	// Pong was 35s ago (> legacy 20s timeout, < PowerSave 3*30s+8s=98s timeout!)
	eng.peers[peerPub] = &peerState{
		pubKey:         peerPub,
		pqKeyID:        peerPQ,
		ip:             "192.168.38.9",
		hostname:       "ali",
		directSession:  &activeSession{sess: sess, remoteAddr: &net.UDPAddr{IP: net.ParseIP("59.110.138.44"), Port: 51821}, isDirect: true, lastUsed: now.Add(-35 * time.Second)},
		lastDirectPong: now.Add(-35 * time.Second),
		directRTTMs:    30,
		lastSeen:       now.Add(-35 * time.Second),
		linkMode:       "direct",
	}
	if _, _, err := eng.reg.Register("192.168.38.9", peerPub, "ali", 51820, "59.110.138.44:51820", "59.110.138.44:51821", false); err != nil {
		t.Fatalf("reg.Register: %v", err)
	}

	// 1. Probe-interval-scaled timeout must still consider 35s pong healthy!
	eng.mu.Lock()
	healthyCnt := eng.healthyDirectPeerCountLocked(now)
	lsa := eng.refreshLocalLSALocked(now, true)
	eng.mu.Unlock()
	if healthyCnt != 1 {
		t.Fatalf("expected 35s pong to remain healthy under 30s PowerSave probe interval, got healthyCnt=%d", healthyCnt)
	}
	if lsa.allowRelay || len(lsa.edges) != 0 {
		t.Fatalf("PowerSave LSA must advertise allowRelay=false and 0 edges, got allowRelay=%v edges=%d", lsa.allowRelay, len(lsa.edges))
	}

	// 2. Idle PowerSave peer -> WireGuard config gets PersistentKeepalive = 0
	eng.syncWireGuardNow()
	confIdle := eng.wgMgr.LastLiveConfig()
	if !strings.Contains(confIdle, "PersistentKeepalive = 0") {
		t.Fatalf("expected idle PowerSave peer to have PersistentKeepalive = 0, got:\n%s", confIdle)
	}

	// 3. Once WG data flows -> PersistentKeepalive switches to 45s
	eng.mu.Lock()
	eng.peers[peerPub].lastWGDataAt = now
	eng.mu.Unlock()
	eng.syncWireGuardNow()
	confActive := eng.wgMgr.LastLiveConfig()
	if !strings.Contains(confActive, "PersistentKeepalive = 45") {
		t.Fatalf("expected active PowerSave peer to have PersistentKeepalive = 45, got:\n%s", confActive)
	}

	// 4. Server-side cooperation: normal 4s server throttles pings to a peerPowerSave mobile peer to 30s
	srv, err := NewEngine(Config{
		PSK:           makeTestKey(215),
		StateDir:      t.TempDir(),
		DryRunWG:      true,
		EnableDHT:     false,
		EnableTracker: false,
	})
	if err != nil {
		t.Fatalf("NewEngine(srv): %v", err)
	}
	defer srv.wgMgr.Close()
	srv.peers[peerPub] = &peerState{
		pubKey:         peerPub,
		pqKeyID:        peerPQ,
		ip:             "192.168.37.25",
		peerPowerSave:  true,
		directSession:  &activeSession{sess: sess, remoteAddr: &net.UDPAddr{IP: net.ParseIP("192.0.2.25"), Port: 51831}, isDirect: true, lastUsed: now},
		lastDirectPong: now.Add(-35 * time.Second),
		directRTTMs:    40,
		directLargeOK:  true,
		lastLargePong:  now.Add(-5 * time.Minute),
		lastSeen:       now,
		linkMode:       "direct",
	}
	srv.mu.Lock()
	srvTimeout := srv.peerDirectPongTimeoutLocked(srv.peers[peerPub])
	srvHealthy := srv.healthyDirectPeerCountLocked(now)
	srv.mu.Unlock()
	if srvTimeout < 90*time.Second || srvHealthy != 1 {
		t.Fatalf("normal server must honor relaxed pong timeout for peerPowerSave peer: timeout=%v healthy=%d", srvTimeout, srvHealthy)
	}

	// 5. Server must NEVER select a peerPowerSave mobile leaf as a relay for another peer.
	otherPub := makeTestKey(220)
	srv.peers[otherPub] = &peerState{
		pubKey: otherPub,
		ip:     "192.168.38.24",
		relayCandidates: map[crypto.Key]relayCandidate{
			peerPub: {rttMs: 25, lastSeen: now},
		},
	}
	srv.mu.Lock()
	relPath, _, _, _ := srv.selectBestRelayPathWithLossLocked(otherPub, now)
	relOK := srv.isRelayPathHealthyLocked(otherPub, []crypto.Key{peerPub}, now)
	srv.mu.Unlock()
	if len(relPath) != 0 || relOK {
		t.Fatalf("must NEVER select peerPowerSave leaf as relay: path=%v ok=%v", relPath, relOK)
	}

	// 6. PowerSave never-seen peer after 50s must NOT be considered recently active (prevents 60s dead-peer tls-fallback spam).
	deadPeer := &peerState{pubKey: makeTestKey(221), ip: "192.168.38.31"}
	eng.mu.Lock()
	eng.startedAt = now.Add(-50 * time.Second)
	deadActive := eng.isPeerRecentlyActiveLocked(deadPeer, false, now)
	eng.mu.Unlock()
	if deadActive {
		t.Fatalf("never-seen peer after 50s in PowerSave mode must NOT be recently active")
	}

	// 7. Single dropped ping on peerPowerSave peer (failStreak=1) must NOT advance relayBetterStreak on a 4s server.
	srv.mu.Lock()
	srv.peers[peerPub].directFailStreak = 1
	srv.peers[peerPub].directRTTMs = 300
	srv.peers[peerPub].directLoss.observe(true, 1.0, now)
	srv.peers[peerPub].relayCandidates = map[crypto.Key]relayCandidate{
		otherPub: {rttMs: 20, lastSeen: now},
	}
	srv.peers[otherPub].directSession = &activeSession{sess: &crypto.TransportSession{RemotePub: otherPub, CreatedAt: now}, remoteAddr: &net.UDPAddr{IP: net.ParseIP("198.51.100.24"), Port: 51831}, isDirect: true, lastUsed: now}
	srv.peers[otherPub].lastDirectPong = now
	srv.peers[otherPub].directRTTMs = 20
	srv.mu.Unlock()
	srv.probeAndEvaluateLinks()
	srv.mu.Lock()
	rbs := srv.peers[peerPub].relayBetterStreak
	lm := srv.peers[peerPub].linkMode
	srv.mu.Unlock()
	if rbs != 0 || lm == "relay" {
		t.Fatalf("single transient drop on peerPowerSave must not advance relayBetterStreak or switch to relay: streak=%d mode=%s", rbs, lm)
	}
}

func TestPowerSaveSpikeDampingAndStaleObservedWGEPGuard(t *testing.T) {
	// 1. Single wireless DATA_STALL outlier (e.g. 35ms -> 8017ms) must be damped on first occurrence
	// and request a fast confirmation probe, then recover cleanly when the confirm pong is normal.
	streak := 0
	rtt, confirm := updateEWMAWithSpikeDamping(35, 8017, false, &streak)
	if !confirm || streak != 1 || rtt > 80 {
		t.Fatalf("expected first outlier damped with confirm probe: rtt=%d confirm=%v streak=%d", rtt, confirm, streak)
	}
	rtt2, confirm2 := updateEWMAWithSpikeDamping(rtt, 38, false, &streak)
	if confirm2 || streak != 0 || rtt2 > 60 {
		t.Fatalf("expected fast recovery after normal confirm pong: rtt=%d confirm=%v streak=%d", rtt2, confirm2, streak)
	}

	// If a second consecutive sample confirms real sustained congestion, absorb without confirm spam.
	rttA, _ := updateEWMAWithSpikeDamping(35, 2000, false, &streak)
	rttB, confirmB := updateEWMAWithSpikeDamping(rttA, 2000, false, &streak)
	if confirmB || streak != 2 || rttB <= rttA+200 {
		t.Fatalf("expected sustained high RTT absorbed on 2nd consecutive spike: rttA=%d rttB=%d confirm=%v streak=%d", rttA, rttB, confirmB, streak)
	}

	// 2. computeDirectWGEndpointLocked & recomputePeerObservedWGEPLocked must discard stale observedWGEP
	// whose public IP disagrees with the live directSession IP (multi-IP CGNAT / AP switch).
	srv, err := NewEngine(Config{
		PSK:      makeTestKey(229),
		Subnet:   "192.168.38.0/24",
		WGPort:   51830,
		DryRunWG: true,
		StateDir: t.TempDir(),
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	now := time.Now()
	srv.observedEndpoint = "59.110.138.44:41234" // behind 1:1 NAT
	srv.ctrlPort.Store(51831)
	peerPub := makeTestKey(230)
	obsPub := makeTestKey(231)
	ps := &peerState{
		pubKey:          peerPub,
		ip:              "192.168.38.30",
		peerBehindNAT:   true,
		controlEndpoint: "219.142.146.144:31315",
		directSession: &activeSession{
			remoteAddr: &net.UDPAddr{IP: net.ParseIP("219.142.146.144"), Port: 31315},
			isDirect:   true,
		},
		observedWGEP: "219.142.145.92:8478", // stale old IP!
		observedWGEPBy: map[crypto.Key]observedWGEPEntry{
			obsPub: {ep: "219.142.145.92:8478", seenAt: now},
		},
	}
	srv.mu.Lock()
	if got := srv.computeDirectWGEndpointLocked(ps); got != "" {
		srv.mu.Unlock()
		t.Fatalf("expected stale observedWGEP with mismatched IP rejected, got %q", got)
	}
	srv.recomputePeerObservedWGEPLocked(ps, now)
	if ps.observedWGEP != "" || len(ps.observedWGEPBy) != 0 {
		srv.mu.Unlock()
		t.Fatalf("expected mismatched observedWGEP purged, got ep=%q len=%d", ps.observedWGEP, len(ps.observedWGEPBy))
	}
	// Matching live IP should be accepted normally.
	srv.recordPeerObservedWGEPLocked(ps, obsPub, "219.142.146.144:30302")
	gotGood := srv.computeDirectWGEndpointLocked(ps)
	srv.mu.Unlock()
	if gotGood != "219.142.146.144:30302" {
		t.Fatalf("expected matching observedWGEP accepted, got %q", gotGood)
	}
}

func TestStaticPortAndLinkHintRelayGuards(t *testing.T) {
	now := time.Now()

	// 1. StaticPort (1:1 cloud EIP with SNAT outbound port translation like 59.110.138.44:31241)
	// must NOT flip isLocalBehindNATLocked() to true and must advertise its static control port in gossip.
	srv, err := NewEngine(Config{
		PSK:        makeTestKey(235),
		Subnet:     "192.168.37.0/24",
		WGPort:     51830,
		StaticPort: true,
		DryRunWG:   true,
		StateDir:   t.TempDir(),
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	srv.mu.Lock()
	srv.localIP, _ = netip.ParseAddr("192.168.37.9")
	srv.ctrlPort.Store(51831)
	srv.observedEndpoint = "59.110.138.44:31241"
	behindNAT := srv.isLocalBehindNATLocked()
	srv.mu.Unlock()
	if behindNAT {
		t.Fatalf("StaticPort node with SNAT egress port must NOT be treated as behind NAT")
	}
	pex := srv.buildPeerExchangeMsg(nil)
	if pex == nil || len(pex.Peers) == 0 || pex.Peers[0].ControlEndpoint != "59.110.138.44:51831" {
		t.Fatalf("StaticPort node must advertise static control port 59.110.138.44:51831, got %+v", pex)
	}

	// 2. allowDirectNATFromRelayLocked must refuse to pull a peer out of relay when relayReasonBetter,
	// degraded direct loss, <30s cooldown, or extreme >2.5s RTT outlier is active.
	peerPub := makeTestKey(236)
	ps := &peerState{
		pubKey:            peerPub,
		ip:                "192.168.37.14",
		linkMode:          "relay",
		relayReasonBetter: true,
		lastLinkSwitch:    now.Add(-2 * time.Minute),
		directRTTMs:       45,
	}
	srv.mu.Lock()
	if srv.allowDirectNATFromRelayLocked(ps, now) {
		srv.mu.Unlock()
		t.Fatalf("must NOT accept MsgLinkHint/FrameDirectWG from relay when relayReasonBetter=true")
	}
	ps.relayReasonBetter = false
	ps.directLoss.observe(true, 1.0, now)
	ps.directLoss.observe(true, 1.0, now)
	if srv.allowDirectNATFromRelayLocked(ps, now) {
		srv.mu.Unlock()
		t.Fatalf("must NOT accept MsgLinkHint/FrameDirectWG from relay when direct loss is degraded")
	}
	ps.directLoss = lossTracker{}
	ps.directRTTMs = 11294
	if srv.allowDirectNATFromRelayLocked(ps, now) {
		srv.mu.Unlock()
		t.Fatalf("must NOT accept MsgLinkHint/FrameDirectWG from relay when direct RTT is extreme (11294ms)")
	}
	ps.directRTTMs = 45
	ps.lastLinkSwitch = now.Add(-15 * time.Second)
	if srv.allowDirectNATFromRelayLocked(ps, now) {
		srv.mu.Unlock()
		t.Fatalf("must NOT accept MsgLinkHint/FrameDirectWG from relay within 30s cooldown")
	}
	ps.lastLinkSwitch = now.Add(-45 * time.Second)
	if !srv.allowDirectNATFromRelayLocked(ps, now) {
		srv.mu.Unlock()
		t.Fatalf("expected clean direct peer after 45s non-relay_better to allow direct-nat recovery")
	}
	srv.mu.Unlock()

	// 3. Stale post-stall 11294ms outlier must be damped and request a fast confirm ping.
	streak := 0
	rtt, confirm := updateEWMAWithSpikeDamping(45, 11294, true, &streak)
	if !confirm || streak != 1 || rtt > 500 {
		t.Fatalf("expected stale post-stall 11294ms pong damped with confirm ping: rtt=%d confirm=%v streak=%d", rtt, confirm, streak)
	}
}

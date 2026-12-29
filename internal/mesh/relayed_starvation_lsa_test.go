package mesh

import (
	"encoding/json"
	"net"
	"testing"
	"time"

	"github.com/vincent-163/wg-mesh/internal/crypto"
)

func newStarvationTestEngine(t *testing.T, hostname string, allowRelay bool) *Engine {
	t.Helper()
	eng, err := NewEngine(Config{
		PSK:           makeTestKey(199),
		Hostname:      hostname,
		StateDir:      t.TempDir(),
		DryRunWG:      true,
		EnableDHT:     false,
		EnableTracker: false,
		AllowRelay:    allowRelay,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	t.Cleanup(func() { eng.wgMgr.Close() })
	return eng
}

// TestGossipDoesNotStarveRelayedPQHandshake verifies the regression fix for the
// permanent relayed PQ-1RTT starvation livelock:
// When a peer behind Symmetric NAT is gossiped every 4-10s with a non-empty WAN
// control_endpoint (cleanCtrlEP != "") and DirectReachable=true while local
// directSession is dead and relayedSession == nil, handleControlMsgOn(MsgPeerExchange)
// MUST NOT stamp ps.lastRelayedAttempt unless it actually calls initiateRelayedHandshake.
// Otherwise probeAndEvaluateLinks()'s 15s flatRelayedRetryInterval can NEVER fire!
func TestGossipDoesNotStarveRelayedPQHandshake(t *testing.T) {
	eng := newStarvationTestEngine(t, "s500", true)
	now := time.Now()

	relayPub := makeTestKey(101)
	relayPQ := makeTestKey(102)
	targetPub := makeTestKey(103)
	targetPQ := makeTestKey(104)

	eng.mu.Lock()
	eng.peers[relayPub] = &peerState{
		pubKey: relayPub,
		ip:     "192.168.37.9",
		directSession: &activeSession{
			sess:       &crypto.TransportSession{RemotePub: relayPub, RemotePQKeyID: relayPQ, LocalIndex: 9101, IsPQFull: true, CreatedAt: now},
			remoteAddr: &net.UDPAddr{IP: net.ParseIP("59.110.138.44"), Port: 51831},
			isDirect:   true,
			lastUsed:   now,
		},
		lastDirectPong: now,
		directRTTMs:    30,
	}
	eng.peers[targetPub] = &peerState{
		pubKey:          targetPub,
		ip:              "192.168.37.14",
		linkMode:        "relay",
		activeRelay:     relayPub,
		activeRelayPath: []crypto.Key{relayPub},
		relayCandidates: map[crypto.Key]relayCandidate{
			relayPub: {rttMs: 30, lastSeen: now},
		},
		// Direct failed; relayedSession was cleared (pq=pending).
		lastRelayedAttempt: now.Add(-20 * time.Second),
	}
	eng.mu.Unlock()

	gossipMsg := &ControlMsg{
		Type: MsgPeerExchange,
		Peers: []GossipPeer{
			{
				PublicKey:       targetPub.Base64(),
				PQKeyID:         targetPQ.Base64(),
				IP:              "192.168.37.14",
				Hostname:        "legion2-win",
				ControlEndpoint: "36.112.180.240:52105",
				DirectRTTMs:     30,
				DirectReachable: true,
				RawWGCap:        true,
			},
		},
	}

	// Simulate gossip arriving from relayPub while DisableDirect == false and cleanCtrlEP != "".
	eng.handleControlMsgOn(relayPub, relayPQ, &net.UDPAddr{IP: net.ParseIP("59.110.138.44"), Port: 51831}, "", crypto.Key{}, gossipMsg)

	eng.mu.Lock()
	afterGossipAttempt := eng.peers[targetPub].lastRelayedAttempt
	eng.mu.Unlock()

	if time.Since(afterGossipAttempt) < 15*time.Second {
		t.Fatalf("gossip with non-empty cleanCtrlEP stamped lastRelayedAttempt (%v ago) without initiating relayed handshake; this starves probeAndEvaluateLinks!",
			time.Since(afterGossipAttempt))
	}

	// Now probeAndEvaluateLinks MUST fire initiateRelayedHandshake (creating pendingPQBoot or pendingPQFull)!
	eng.probeAndEvaluateLinks()

	eng.mu.Lock()
	hasPendingRelayed := false
	for _, pf := range eng.pendingPQFull {
		if pf.viaRelay == relayPub && pf.targetPub == targetPub {
			hasPendingRelayed = true
		}
	}
	for _, pb := range eng.pendingPQBoot {
		if pb.viaRelay == relayPub && pb.targetPub == targetPub {
			hasPendingRelayed = true
		}
	}
	afterProbeAttempt := eng.peers[targetPub].lastRelayedAttempt
	eng.mu.Unlock()

	if !hasPendingRelayed {
		t.Fatalf("expected probeAndEvaluateLinks to initiate relayed PQ handshake via relayPub after gossip")
	}
	if time.Since(afterProbeAttempt) > 5*time.Second {
		t.Fatalf("expected probeAndEvaluateLinks to update lastRelayedAttempt, got %v ago", time.Since(afterProbeAttempt))
	}
}

// TestAntiZombieLSAAndRestartTakeover verifies:
//  1. refreshLocalLSALocked seeds lsaSeq from monotonic Unix seconds (outranking legacy low seqs after restart).
//  2. Third-party re-gossip of an unchanged seq MUST NOT refresh receivedAt (zombie LSAs expire cleanly after lsaTTL).
//  3. Direct origin (fromPub == origin) sending a restarted lower-seq LSA overwrites stale pre-restart LSA after 5s.
//  4. cleanupExpired() deletes remote LSAs older than lsaTTL.
func TestAntiZombieLSAAndRestartTakeover(t *testing.T) {
	eng := newStarvationTestEngine(t, "s500", true)
	t0 := time.Now()

	// 1. Local lsaSeq seeded from Unix seconds (>= 1_700_000_000) and strictly monotonic.
	eng.mu.Lock()
	lsa1 := eng.refreshLocalLSALocked(t0, true)
	lsa2 := eng.refreshLocalLSALocked(t0, true)
	eng.mu.Unlock()
	if lsa1.seq < 1_700_000_000 {
		t.Fatalf("expected Unix-timestamp-seeded lsaSeq >= 1700000000, got %d", lsa1.seq)
	}
	if lsa2.seq <= lsa1.seq {
		t.Fatalf("expected strictly monotonic lsaSeq: lsa1=%d lsa2=%d", lsa1.seq, lsa2.seq)
	}

	originPub := makeTestKey(111)
	gossiperPub := makeTestKey(112)
	edgePeerOld := makeTestKey(113)
	edgePeerNew := makeTestKey(114)

	// 2. Third-party gossips dead/pre-restart LSA (seq=15498) at t0.
	zombieLSA := NodeLSA{
		OriginPub:   originPub.Base64(),
		Seq:         15498,
		AllowRelay:  true,
		MultiHopCap: true,
		Edges:       []LSAEdge{{PeerPub: edgePeerOld.Base64(), RTTMs: 30}},
	}
	eng.mu.Lock()
	eng.ingestLSAsFromLocked(gossiperPub, []NodeLSA{zombieLSA}, t0)
	// 20s later, third-party re-gossips the exact same seq=15498 -> MUST NOT refresh receivedAt!
	eng.ingestLSAsFromLocked(gossiperPub, []NodeLSA{zombieLSA}, t0.Add(20*time.Second))
	gotAfterThirdParty := eng.lsas[originPub]
	eng.mu.Unlock()
	if gotAfterThirdParty == nil || !gotAfterThirdParty.receivedAt.Equal(t0) {
		t.Fatalf("third-party re-gossip of unchanged seq must NOT refresh receivedAt: got=%v want=%v",
			gotAfterThirdParty.receivedAt, t0)
	}

	// 3. Direct origin (restarted legacy node with seq=2793 < 15498) sends its real LSA directly at t0+10s -> MUST take over!
	restartedOriginLSA := NodeLSA{
		OriginPub:   originPub.Base64(),
		Seq:         2793,
		AllowRelay:  true,
		MultiHopCap: true,
		Edges:       []LSAEdge{{PeerPub: edgePeerNew.Base64(), RTTMs: 29}},
	}
	eng.mu.Lock()
	eng.ingestLSAsFromLocked(originPub, []NodeLSA{restartedOriginLSA}, t0.Add(10*time.Second))
	gotAfterOrigin := eng.lsas[originPub]
	eng.mu.Unlock()
	if gotAfterOrigin == nil || gotAfterOrigin.seq != 2793 || len(gotAfterOrigin.edges) != 1 || gotAfterOrigin.edges[0].peerPub != edgePeerNew {
		t.Fatalf("direct authoritative LSA from restarted origin must replace stale zombie LSA; got=%+v", gotAfterOrigin)
	}

	// 4. Third-party stale gossip with old seq=15498 AFTER origin took over? Wait:
	//    If a legacy peer still gossips 15498, Unix-seeded seq (1.79e9) strictly outranks 15498!
	//    Verify Unix-seeded fresh LSA rejects older third-party gossip cleanly:
	unixOriginLSA := NodeLSA{
		OriginPub:   originPub.Base64(),
		Seq:         uint64(t0.Unix()),
		AllowRelay:  true,
		MultiHopCap: true,
		Edges:       []LSAEdge{{PeerPub: edgePeerNew.Base64(), RTTMs: 29}},
	}
	eng.mu.Lock()
	eng.ingestLSAsFromLocked(originPub, []NodeLSA{unixOriginLSA}, t0.Add(12*time.Second))
	eng.ingestLSAsFromLocked(gossiperPub, []NodeLSA{zombieLSA}, t0.Add(50*time.Second))
	gotStillFresh := eng.lsas[originPub]
	eng.mu.Unlock()
	if gotStillFresh == nil || gotStillFresh.seq != uint64(t0.Unix()) {
		t.Fatalf("stale third-party LSA must NOT overwrite fresh Unix-seeded LSA; got seq=%d", gotStillFresh.seq)
	}

	// 5. After lsaTTL without origin refresh, cleanupExpired() must evict the expired remote LSA.
	eng.mu.Lock()
	eng.lsas[originPub].receivedAt = time.Now().Add(-(lsaTTL + 5*time.Second))
	eng.mu.Unlock()
	eng.cleanupExpired()
	eng.mu.Lock()
	_, stillExists := eng.lsas[originPub]
	eng.mu.Unlock()
	if stillExists {
		t.Fatalf("expected cleanupExpired to evict remote LSA older than lsaTTL")
	}
}

// TestOptimizeRelayPreservesHealthyRelayedSession verifies that smooth OPTIMIZE relay
// transitions (when oldRelay is still healthy) keep ps.relayedSession intact instead of
// wiping it to nil (which caused pq=pending churn).
func TestOptimizeRelayPreservesHealthyRelayedSession(t *testing.T) {
	eng := newStarvationTestEngine(t, "r730xd", true)
	now := time.Now()

	relay1 := makeTestKey(121)
	relay2 := makeTestKey(122)
	target := makeTestKey(123)
	targetPQ := makeTestKey(124)

	relSess := &activeSession{
		sess:     &crypto.TransportSession{RemotePub: target, RemotePQKeyID: targetPQ, LocalIndex: 9201, IsPQFull: true, CreatedAt: now},
		viaRelay: relay1,
		isDirect: false,
		lastUsed: now,
	}

	eng.mu.Lock()
	eng.peers[relay1] = &peerState{
		pubKey: relay1,
		ip:     "192.168.37.2",
		directSession: &activeSession{
			sess:       &crypto.TransportSession{RemotePub: relay1, LocalIndex: 9202, IsPQFull: true, CreatedAt: now},
			remoteAddr: &net.UDPAddr{IP: net.ParseIP("192.168.1.10"), Port: 51831},
			isDirect:   true,
			lastUsed:   now,
		},
		lastDirectPong: now,
		directRTTMs:    5,
	}
	eng.peers[relay2] = &peerState{
		pubKey: relay2,
		ip:     "192.168.37.9",
		directSession: &activeSession{
			sess:         &crypto.TransportSession{RemotePub: relay2, LocalIndex: 9203, IsPQFull: true, CreatedAt: now},
			tlsChannelID: "out:59.110.138.44:443",
			isDirect:     true,
			lastUsed:     now,
		},
		lastDirectPong: now,
		directRTTMs:    30,
	}
	eng.peers[target] = &peerState{
		pubKey:                target,
		ip:                    "192.168.37.23",
		linkMode:              "relay",
		activeRelay:           relay1,
		activeRelayPath:       []crypto.Key{relay1},
		relayedSession:        relSess,
		relayEnteredAt:        now.Add(-2 * time.Minute),
		lastLinkSwitch:        now.Add(-2 * time.Minute),
		betterRelayPathStreak: relayOptimizeStreakRequired - 1,
		relayCandidates: map[crypto.Key]relayCandidate{
			// relay1 has 400ms / 20% loss; relay2 has 30ms / 0% loss -> triggers OPTIMIZE!
			relay1: {rttMs: 350, lossBP: 2000, lastSeen: now},
			relay2: {rttMs: 30, lossBP: 0, lastSeen: now},
		},
	}
	eng.mu.Unlock()

	eng.probeAndEvaluateLinks()

	eng.mu.Lock()
	ps := eng.peers[target]
	gotRelay := ps.activeRelay
	gotSess := ps.relayedSession
	eng.mu.Unlock()

	if gotRelay != relay2 {
		t.Fatalf("expected OPTIMIZE relay1 -> relay2, got %s", gotRelay.Short())
	}
	if gotSess != relSess {
		t.Fatalf("OPTIMIZE relay must preserve healthy ps.relayedSession (no pq=pending churn); got %v", gotSess)
	}
}

// TestPeerExchangeBatchesStayUnderEthernetMTU verifies that PeerExchange packets with
// full bandwidth/loss/TLS metadata stay strictly below Ethernet MTU (<= 1400B) so WAN
// UDP control frames never suffer IP fragmentation.
func TestPeerExchangeBatchesStayUnderEthernetMTU(t *testing.T) {
	eng := newStarvationTestEngine(t, "ali", true)
	now := time.Now()
	eng.mu.Lock()
	for i := 0; i < 16; i++ {
		pk := makeTestKey(byte(140 + i))
		pq := makeTestKey(byte(170 + i))
		eng.peers[pk] = &peerState{
			pubKey:          pk,
			pqKeyID:         pq,
			ip:              "192.168.37.20",
			hostname:        "prod-tencentcloud-tokyo-lighthouse",
			controlEndpoint: "101.32.101.46:51831",
			observedWGEP:    "101.32.101.46:51830",
			lanEndpoints:    []string{"192.168.1.10:51831", "10.37.14.165:51831"},
			tlsEndpoints:    []string{"101.32.101.46:443"},
			tlsSNI:          "aws.amazon.com",
			directSession: &activeSession{
				sess:       &crypto.TransportSession{RemotePub: pk, RemotePQKeyID: pq, LocalIndex: uint32(9300 + i), IsPQFull: true, CreatedAt: now},
				remoteAddr: &net.UDPAddr{IP: net.ParseIP("101.32.101.46"), Port: 51831},
				isDirect:   true,
				lastUsed:   now,
			},
			lastDirectPong: now,
			directRTTMs:    65,
		}
	}
	eng.mu.Unlock()

	batches := eng.buildPeerExchangeBatches(&net.UDPAddr{IP: net.ParseIP("36.112.180.240"), Port: 52105})
	for idx, b := range batches {
		raw, err := json.Marshal(b)
		if err != nil {
			t.Fatalf("batch %d marshal failed: %v", idx, err)
		}
		// Add 1B FrameControlJSON + 29B TransportSession encryption overhead.
		udpPayloadLen := len(raw) + 30
		if udpPayloadLen > 1400 {
			t.Fatalf("PeerExchange batch %d UDP payload %d exceeds 1400B single-MTU safety limit (peers=%d lsas=%d)",
				idx, udpPayloadLen, len(b.Peers), len(b.LSAs))
		}
	}
}

package mesh

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/vincent-163/wg-mesh/internal/crypto"
)

func TestTopologySnapshot_PassiveEdgesAndShortestPath(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(Config{
		PSK:        psk,
		Hostname:   "Redmi-K70-Pro",
		Subnet:     "192.168.37.0/24",
		StateDir:   t.TempDir(),
		DryRunWG:   true,
		AllowRelay: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	selfPub := eng.wgMgr.PublicKey()
	pubA := makeTestKey(31) // ali
	pubB := makeTestKey(32) // tokyo
	pubC := makeTestKey(33) // bandw

	_, _, _ = eng.reg.Register("192.168.37.9", pubA, "ali", 51830, "59.110.138.44:51830", "59.110.138.44:51831", true)
	_, _, _ = eng.reg.Register("192.168.37.28", pubB, "tokyo", 51830, "101.32.101.46:51830", "101.32.101.46:51831", true)
	_, _, _ = eng.reg.Register("192.168.37.7", pubC, "bandw", 51830, "74.211.104.103:51830", "74.211.104.103:51831", true)

	dummySess := &crypto.TransportSession{IsPQFull: true}
	addrA := &net.UDPAddr{IP: net.ParseIP("59.110.138.44"), Port: 51831}
	addrB := &net.UDPAddr{IP: net.ParseIP("101.32.101.46"), Port: 51831}

	eng.mu.Lock()
	eng.localIP = netip.MustParseAddr("192.168.37.25")
	psA := eng.getOrCreatePeerLocked(pubA)
	psA.ip = "192.168.37.9"
	psA.hostname = "ali"
	psA.linkMode = "direct"
	psA.directRTTMs = 20
	psA.lastDirectPong = now
	psA.lastSeen = now
	psA.directSession = &activeSession{sess: dummySess, remoteAddr: addrA, isDirect: true, lastUsed: now}
	psA.multiHopCap = true

	psB := eng.getOrCreatePeerLocked(pubB)
	psB.ip = "192.168.37.28"
	psB.hostname = "tokyo"
	psB.linkMode = "direct-tls"
	psB.directRTTMs = 180
	psB.lastDirectPong = now
	psB.lastSeen = now
	psB.directSession = &activeSession{sess: dummySess, remoteAddr: addrB, tlsChannelID: "tls-1", isDirect: true, lastUsed: now}
	psB.multiHopCap = true

	psC := eng.getOrCreatePeerLocked(pubC)
	psC.ip = "192.168.37.7"
	psC.hostname = "bandw"
	psC.linkMode = "relay"
	psC.activeRelay = pubA
	psC.activeRelayPath = []crypto.Key{pubA, pubB}
	psC.lastSeen = now
	psC.relayedSession = &activeSession{sess: dummySess, viaRelay: pubA, isDirect: false, lastUsed: now}

	eng.lsas = map[crypto.Key]*storedLSA{
		pubA: {
			originPub:   pubA,
			seq:         5,
			allowRelay:  true,
			multiHopCap: true,
			receivedAt:  now,
			edges: []storedLSAEdge{
				{peerPub: selfPub, rttMs: 22},
				{peerPub: pubB, rttMs: 35},
				{peerPub: pubC, rttMs: 140},
			},
		},
		pubB: {
			originPub:   pubB,
			seq:         7,
			allowRelay:  true,
			multiHopCap: true,
			receivedAt:  now,
			edges: []storedLSAEdge{
				{peerPub: pubA, rttMs: 37},
				{peerPub: pubC, rttMs: 95},
			},
		},
	}
	seqBefore := eng.lsaSeq
	eng.mu.Unlock()

	snap := eng.Topology()

	// Strictly passive: must not bump lsaSeq
	eng.mu.Lock()
	seqAfter := eng.lsaSeq
	eng.mu.Unlock()
	if seqBefore != seqAfter {
		t.Fatalf("Topology() must be passive and not mutate lsaSeq: before=%d after=%d", seqBefore, seqAfter)
	}

	if len(snap.PeerEdges) < 4 {
		t.Fatalf("expected >=4 deduplicated peer edges, got %d: %+v", len(snap.PeerEdges), snap.PeerEdges)
	}

	// Verify peer-to-peer edge (ali <-> tokyo) exists with ~36ms average (35 and 37)
	foundAB := false
	for _, ed := range snap.PeerEdges {
		if (ed.FromIP == "192.168.37.9" && ed.ToIP == "192.168.37.28") ||
			(ed.FromIP == "192.168.37.28" && ed.ToIP == "192.168.37.9") {
			foundAB = true
			if ed.RTTMs != 36 {
				t.Fatalf("expected ali<->tokyo avg RTT 36ms, got %d (%+v)", ed.RTTMs, ed)
			}
		}
	}
	if !foundAB {
		t.Fatalf("missing peer-to-peer edge ali<->tokyo in %+v", snap.PeerEdges)
	}

	// Verify shortest path for tokyo: direct=180ms vs via ali=20+35=55ms -> shortest should be relay via ali (55ms)!
	byIP := map[string]PeerRouteInfo{}
	for _, r := range snap.PeerRoutes {
		byIP[r.IP] = r
	}
	rB := byIP["192.168.37.28"]
	if rB.ShortestType != "relay" || rB.ShortestRTTMs != 55 || len(rB.ShortestPath) != 3 || rB.ShortestPath[1] != "192.168.37.9" {
		t.Fatalf("expected tokyo shortest path via ali (55ms), got: %+v", rB)
	}
	// Verify shortest path for bandw: via ali->tokyo=20+35+95=150ms vs via ali=20+140=160ms -> ali->tokyo (150ms)!
	rC := byIP["192.168.37.7"]
	if rC.ShortestType != "relay" || rC.ShortestRTTMs != 150 || len(rC.ShortestPath) != 4 {
		t.Fatalf("expected bandw shortest path via ali->tokyo (150ms), got: %+v", rC)
	}
}

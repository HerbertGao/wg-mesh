package discovery

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestBencodeRoundTrip(t *testing.T) {
	orig := map[string]any{
		"t": []byte("aa"),
		"y": "q",
		"q": "get_peers",
		"a": map[string]any{
			"id":        []byte("01234567890123456789"),
			"info_hash": []byte("abcdefghij0123456789"),
			"port":      51821,
		},
	}
	enc, err := BencodeEncode(orig)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := BencodeDecode(enc)
	if err != nil {
		t.Fatal(err)
	}
	dict := dec.(map[string]any)
	if string(dict["q"].([]byte)) != "get_peers" {
		t.Fatalf("unexpected decoded q: %v", dict["q"])
	}
}

func TestBencodeSecurity_IntOverflowDepthAndElementLimits(t *testing.T) {
	// 1. P0 #1: 64-bit signed int overflow string length (previously caused wraparound + make([]byte, MaxInt64) panic!)
	overflowPayloads := [][]byte{
		[]byte("9223372036854775807:a"),
		[]byte("9223372036854775800:abcdef"),
		[]byte("d1:a9223372036854775807:xe"),
		[]byte("999999999999999999999999:a"),
		[]byte("1000000:a"),
	}
	for _, p := range overflowPayloads {
		if _, err := BencodeDecode(p); err == nil {
			t.Fatalf("expected overflow/oversized bencode %q to return error", string(p))
		}
	}

	// 2. Deep nesting must fail with ErrBencodeTooDeep (no stack overflow)
	deep := make([]byte, 0, 200)
	for i := 0; i < 64; i++ {
		deep = append(deep, 'l')
	}
	for i := 0; i < 64; i++ {
		deep = append(deep, 'e')
	}
	if _, err := BencodeDecode(deep); !errors.Is(err, ErrBencodeTooDeep) {
		t.Fatalf("expected ErrBencodeTooDeep on 64-deep list, got %v", err)
	}

	// 3. Excessive element count must fail with ErrBencodeTooComplex
	many := make([]byte, 0, 10000)
	many = append(many, 'l')
	for i := 0; i < maxBencodeElements+50; i++ {
		many = append(many, 'i', '1', 'e')
	}
	many = append(many, 'e')
	if _, err := BencodeDecode(many); !errors.Is(err, ErrBencodeTooComplex) {
		t.Fatalf("expected ErrBencodeTooComplex on >%d elements, got %v", maxBencodeElements, err)
	}
}

func TestBEP5DHTAnnounceAndDiscover(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var ih [20]byte
	copy(ih[:], "wg-mesh-test-infohsh")

	// Start a real BEP 5 DHT node acting as bootstrap router
	routerConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer routerConn.Close()
	routerDHT := NewDHTClient(ih, 0, false, nil, func(addr *net.UDPAddr, data []byte) error {
		_, err := routerConn.WriteToUDP(data, addr)
		return err
	}, nil)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, src, err := routerConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			routerDHT.HandlePacket(src, append([]byte(nil), buf[:n]...))
		}
	}()

	routerAddr := routerConn.LocalAddr().String()

	// Node A announces to DHT router
	connA, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer connA.Close()
	portA := uint16(connA.LocalAddr().(*net.UDPAddr).Port)
	dhtA := NewDHTClient(ih, portA, false, []string{routerAddr}, func(addr *net.UDPAddr, data []byte) error {
		_, err := connA.WriteToUDP(data, addr)
		return err
	}, nil)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, src, err := connA.ReadFromUDP(buf)
			if err != nil {
				return
			}
			dhtA.HandlePacket(src, append([]byte(nil), buf[:n]...))
		}
	}()
	dhtA.AnnounceOnce(ctx)

	// Node B queries DHT router and MUST discover Node A's IP:port!
	connB, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer connB.Close()
	portB := uint16(connB.LocalAddr().(*net.UDPAddr).Port)

	var mu sync.Mutex
	found := make(map[netip.AddrPort]bool)
	dhtB := NewDHTClient(ih, portB, false, []string{routerAddr}, func(addr *net.UDPAddr, data []byte) error {
		_, err := connB.WriteToUDP(data, addr)
		return err
	}, func(ap netip.AddrPort, source string) {
		mu.Lock()
		found[ap] = true
		mu.Unlock()
	})
	go func() {
		buf := make([]byte, 4096)
		for {
			n, src, err := connB.ReadFromUDP(buf)
			if err != nil {
				return
			}
			dhtB.HandlePacket(src, append([]byte(nil), buf[:n]...))
		}
	}()
	dhtB.AnnounceOnce(ctx)

	wantA := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), portA)
	mu.Lock()
	ok := found[wantA]
	mu.Unlock()
	if !ok {
		t.Fatalf("DHT node B did not discover node A (%v); found=%v", wantA, found)
	}
}

func TestDHTSecurity_UnsolicitedResponseAndTokenVerification(t *testing.T) {
	var ih [20]byte
	copy(ih[:], "wg-mesh-sec-infohash")

	var peerHits atomic.Int32
	var sentResponses [][]byte
	var sentMu sync.Mutex

	dht := NewDHTClient(ih, 51821, false, nil, func(addr *net.UDPAddr, data []byte) error {
		sentMu.Lock()
		sentResponses = append(sentResponses, append([]byte(nil), data...))
		sentMu.Unlock()
		return nil
	}, func(ap netip.AddrPort, source string) {
		peerHits.Add(1)
	})

	// 1. Unsolicited BEP 5 response carrying fake peer values MUST be dropped completely (prevents ~200x amplification!)
	fakeVictim := []byte{198, 51, 100, 99, 0xCA, 0x6D} // 198.51.100.99:51821
	unsolicitedResp, _ := BencodeEncode(map[string]any{
		"t": []byte("abcd"),
		"y": "r",
		"r": map[string]any{
			"id":     []byte("12345678901234567890"),
			"token":  []byte("spoofed-tok"),
			"values": []any{fakeVictim, fakeVictim, fakeVictim},
		},
	})
	attackerSrc := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 50), Port: 6881}
	dht.HandlePacket(attackerSrc, unsolicitedResp)
	if peerHits.Load() != 0 {
		t.Fatalf("unsolicited DHT response must NOT invoke onPeer; got %d hits", peerHits.Load())
	}
	known, _, _, _ := dht.Stats()
	if known != 0 || len(dht.tokens) != 0 {
		t.Fatalf("unsolicited DHT response must NOT pollute knownNodes(%d) or tokens(%d)", known, len(dht.tokens))
	}

	// 2. Response with matching tx ID but WRONG source IP/port MUST also be dropped!
	ch := make(chan map[string]any, 1)
	dht.mu.Lock()
	dht.pending["tx99"] = pendingDHTQuery{
		ch:     ch,
		target: netip.MustParseAddrPort("198.51.100.10:6881"),
		query:  "get_peers",
	}
	dht.mu.Unlock()
	wrongSrcResp, _ := BencodeEncode(map[string]any{
		"t": []byte("tx99"),
		"y": "r",
		"r": map[string]any{
			"id":     []byte("12345678901234567890"),
			"values": []any{fakeVictim},
		},
	})
	dht.HandlePacket(attackerSrc, wrongSrcResp)
	if peerHits.Load() != 0 {
		t.Fatalf("DHT response from wrong source IP must NOT be accepted")
	}

	// 3. announce_peer with forged/missing token MUST be rejected (no localPeers entry, no onPeer callback!)
	forgedAnnounce, _ := BencodeEncode(map[string]any{
		"t": []byte("aa"),
		"y": "q",
		"q": "announce_peer",
		"a": map[string]any{
			"id":        []byte("12345678901234567890"),
			"info_hash": ih[:],
			"port":      51821,
			"token":     []byte("badtoken"),
		},
	})
	dht.HandlePacket(attackerSrc, forgedAnnounce)
	if peerHits.Load() != 0 || len(dht.localPeers) != 0 {
		t.Fatalf("forged announce_peer token must be rejected: hits=%d localPeers=%d", peerHits.Load(), len(dht.localPeers))
	}

	// 4. announce_peer with valid HMAC token obtained from makeToken(src) MUST succeed!
	validTok := dht.makeToken(attackerSrc)
	validAnnounce, _ := BencodeEncode(map[string]any{
		"t": []byte("bb"),
		"y": "q",
		"q": "announce_peer",
		"a": map[string]any{
			"id":        []byte("12345678901234567890"),
			"info_hash": ih[:],
			"port":      51821,
			"token":     validTok,
		},
	})
	dht.HandlePacket(attackerSrc, validAnnounce)
	if peerHits.Load() != 1 || len(dht.localPeers) != 1 {
		t.Fatalf("valid announce_peer token should succeed: hits=%d localPeers=%d", peerHits.Load(), len(dht.localPeers))
	}
}

func TestTrackerSecurity_NoDefaultPlaintextHTTPAndGenericHeaders(t *testing.T) {
	for _, tr := range DefaultTrackers {
		if strings.HasPrefix(strings.ToLower(tr), "http://") {
			t.Fatalf("DefaultTrackers must not contain plaintext http:// tracker: %s", tr)
		}
	}

	var gotUA, gotPeerID string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		gotPeerID = r.URL.Query().Get("peer_id")
		resp, _ := BencodeEncode(map[string]any{"interval": 60, "peers": []byte{}})
		_, _ = w.Write(resp)
	}))
	defer srv.Close()

	var ih [20]byte
	copy(ih[:], "wg-mesh-hdr-test1234")
	tc := NewTrackerClient(ih, 51821, []string{srv.URL + "/announce"}, nil)
	tc.AnnounceAll(context.Background())

	if strings.Contains(strings.ToLower(gotUA), "wg-mesh") {
		t.Fatalf("tracker User-Agent must not leak wg-mesh fingerprint: %q", gotUA)
	}
	if strings.HasPrefix(gotPeerID, "-WM0100-") {
		t.Fatalf("tracker peer_id must not use conspicuous -WM0100- prefix: %q", gotPeerID)
	}
}

func TestInfoHashRotation_SeamlessPreWarmAndGraceDiscovery(t *testing.T) {
	var ihDay1, ihDay2 [20]byte
	copy(ihDay1[:], "epoch-day-1-infohash")
	copy(ihDay2[:], "epoch-day-2-infohash")

	// 1. Tracker dual-announce across rollover:
	//    Node A (pre-warm 23:30 UTC) announces (Day1, Day2);
	//    Node B (grace 00:30 UTC, 1h clock skew across midnight) announces (Day2, Day1).
	var mu sync.Mutex
	swarm := make(map[string]map[netip.AddrPort]bool)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ih := r.URL.Query().Get("info_hash")
		portStr := r.URL.Query().Get("port")
		var p uint16 = 51821
		if portStr == "51822" {
			p = 51822
		}
		ap := netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(p % 250)}), p)

		mu.Lock()
		if swarm[ih] == nil {
			swarm[ih] = make(map[netip.AddrPort]bool)
		}
		swarm[ih][ap] = true
		var compact []byte
		for peer := range swarm[ih] {
			ip4 := peer.Addr().As4()
			compact = append(compact, ip4[:]...)
			compact = append(compact, byte(peer.Port()>>8), byte(peer.Port()))
		}
		mu.Unlock()

		resp, _ := BencodeEncode(map[string]any{"interval": 60, "peers": compact})
		_, _ = w.Write(resp)
	}))
	defer srv.Close()

	var foundOnA, foundOnB atomic.Int32
	tcA := NewTrackerClient(ihDay1, 51821, []string{srv.URL + "/announce"}, func(ap netip.AddrPort, _ string) {
		if ap.Port() == 51822 {
			foundOnA.Add(1)
		}
	})
	tcA.SetInfoHashProvider(func() InfoHashWindow {
		return InfoHashWindow{Primary: ihDay1, Secondary: ihDay2, HasSecondary: true, Accepted: [][20]byte{ihDay1, ihDay2}}
	})

	tcB := NewTrackerClient(ihDay2, 51822, []string{srv.URL + "/announce"}, func(ap netip.AddrPort, _ string) {
		if ap.Port() == 51821 {
			foundOnB.Add(1)
		}
	})
	tcB.SetInfoHashProvider(func() InfoHashWindow {
		return InfoHashWindow{Primary: ihDay2, Secondary: ihDay1, HasSecondary: true, Accepted: [][20]byte{ihDay1, ihDay2}}
	})

	tcA.AnnounceAll(context.Background())
	tcB.AnnounceAll(context.Background())
	tcA.AnnounceAll(context.Background())

	if foundOnA.Load() == 0 || foundOnB.Load() == 0 {
		t.Fatalf("clock-skewed nodes across rollover failed seamless Tracker discovery: A=%d B=%d", foundOnA.Load(), foundOnB.Load())
	}
	mu.Lock()
	day1Count := len(swarm[string(ihDay1[:])])
	day2Count := len(swarm[string(ihDay2[:])])
	mu.Unlock()
	if day1Count < 2 || day2Count < 2 {
		t.Fatalf("expected BOTH Day1 and Day2 swarms pre-warmed/populated during overlap, got day1=%d day2=%d", day1Count, day2Count)
	}

	// 2. DHT inbound matchesInfoHash accepts prev/cur/next and dual-announces both hashes during overlap
	connBoot, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer connBoot.Close()
	connPeer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer connPeer.Close()

	var dhtDiscovered atomic.Int32
	dhtBoot := NewDHTClient(ihDay2, uint16(connBoot.LocalAddr().(*net.UDPAddr).Port), false, nil, func(a *net.UDPAddr, d []byte) error {
		_, err := connBoot.WriteToUDP(d, a)
		return err
	}, func(netip.AddrPort, string) {
		dhtDiscovered.Add(1)
	})
	dhtBoot.SetInfoHashProvider(func() InfoHashWindow {
		return InfoHashWindow{Primary: ihDay2, Secondary: ihDay1, HasSecondary: true, Accepted: [][20]byte{ihDay1, ihDay2}}
	})

	dhtPeer := NewDHTClient(ihDay1, uint16(connPeer.LocalAddr().(*net.UDPAddr).Port), false, []string{connBoot.LocalAddr().String()}, func(a *net.UDPAddr, d []byte) error {
		_, err := connPeer.WriteToUDP(d, a)
		return err
	}, nil)
	dhtPeer.SetInfoHashProvider(func() InfoHashWindow {
		return InfoHashWindow{Primary: ihDay1, Secondary: ihDay2, HasSecondary: true, Accepted: [][20]byte{ihDay1, ihDay2}}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	go func() {
		buf := make([]byte, 4096)
		for {
			_ = connBoot.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			n, src, err := connBoot.ReadFromUDP(buf)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				continue
			}
			dhtBoot.HandlePacket(src, append([]byte(nil), buf[:n]...))
		}
	}()
	go func() {
		buf := make([]byte, 4096)
		for {
			_ = connPeer.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			n, src, err := connPeer.ReadFromUDP(buf)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				continue
			}
			dhtPeer.HandlePacket(src, append([]byte(nil), buf[:n]...))
		}
	}()

	dhtPeer.AnnounceOnce(ctx)
	if dhtDiscovered.Load() < 2 {
		t.Fatalf("expected DHT dual-announce during overlap to populate BOTH primary and secondary hashes (>=2), got %d", dhtDiscovered.Load())
	}
}

func TestBEP15UDPTracker(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Spin up minimal BEP 15 UDP tracker
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	go func() {
		buf := make([]byte, 1024)
		for {
			n, src, err := srv.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n < 16 {
				continue
			}
			action := binary.BigEndian.Uint32(buf[8:12])
			txID := binary.BigEndian.Uint32(buf[12:16])
			if action == 0 {
				var resp [16]byte
				binary.BigEndian.PutUint32(resp[0:4], 0)
				binary.BigEndian.PutUint32(resp[4:8], txID)
				binary.BigEndian.PutUint64(resp[8:16], 0x1122334455667788)
				_, _ = srv.WriteToUDP(resp[:], src)
			} else if action == 1 && n >= 98 {
				resp := make([]byte, 26)
				binary.BigEndian.PutUint32(resp[0:4], 1)
				binary.BigEndian.PutUint32(resp[4:8], txID)
				binary.BigEndian.PutUint32(resp[8:12], 60) // interval
				binary.BigEndian.PutUint32(resp[12:16], 1) // leechers
				binary.BigEndian.PutUint32(resp[16:20], 1) // seeders
				// Return peer 10.20.30.40:51821
				copy(resp[20:24], []byte{10, 20, 30, 40})
				binary.BigEndian.PutUint16(resp[24:26], 51821)
				_, _ = srv.WriteToUDP(resp, src)
			}
		}
	}()

	var ih [20]byte
	copy(ih[:], "wg-mesh-udp-tracker!")
	var found []netip.AddrPort
	tc := NewTrackerClient(ih, 51821, []string{"udp://" + srv.LocalAddr().String() + "/announce"}, func(ap netip.AddrPort, src string) {
		found = append(found, ap)
	})
	tc.AnnounceAll(ctx)

	if len(found) != 1 || found[0].String() != "10.20.30.40:51821" {
		t.Fatalf("expected [10.20.30.40:51821], got %v", found)
	}
}

func TestLANBeaconAuthAndInfoHashWindow(t *testing.T) {
	var macKey, wrongKey [32]byte
	for i := range macKey {
		macKey[i] = byte(i + 1)
		wrongKey[i] = byte(i + 99)
	}
	var ihCur, ihPrev, ihOther [20]byte
	copy(ihCur[:], "cur-hash-lan-beacon1")
	copy(ihPrev[:], "prv-hash-lan-beacon2")
	copy(ihOther[:], "oth-hash-lan-beacon3")

	var discovered []netip.AddrPort
	receiver := NewLANBeacon(macKey, ihCur, 51831, 51899, nil, func(ap netip.AddrPort, source string) {
		if source != "lan-beacon" {
			t.Errorf("expected source lan-beacon, got %s", source)
		}
		discovered = append(discovered, ap)
	})
	receiver.SetInfoHashProvider(func() InfoHashWindow {
		return InfoHashWindow{
			Primary:      ihCur,
			Secondary:    ihPrev,
			HasSecondary: true,
			Accepted:     [][20]byte{ihCur, ihPrev},
		}
	})

	sender := NewLANBeacon(macKey, ihCur, 51831, 51899, nil, nil)
	pktCur := sender.BuildPacket(ihCur)
	pktPrev := sender.BuildPacket(ihPrev)
	pktOther := sender.BuildPacket(ihOther)

	wrongSender := NewLANBeacon(wrongKey, ihCur, 51831, 51899, nil, nil)
	pktWrongKey := wrongSender.BuildPacket(ihCur)

	lanSrc := &net.UDPAddr{IP: net.IPv4(192, 168, 125, 102), Port: 51899}
	wanSrc := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 5), Port: 51899}

	// 1. Wrong MAC key -> rejected
	if receiver.HandlePacket(lanSrc, pktWrongKey[:]) {
		t.Fatalf("expected wrong PSK MAC1 beacon to be rejected")
	}
	// 2. Tampered byte -> rejected
	tampered := pktCur
	tampered[13] ^= 0x01
	if receiver.HandlePacket(lanSrc, tampered[:]) {
		t.Fatalf("expected tampered beacon to be rejected")
	}
	// 3. Wrong InfoHash -> rejected
	if receiver.HandlePacket(lanSrc, pktOther[:]) {
		t.Fatalf("expected mismatched InfoHash beacon to be rejected")
	}
	// 4. Public WAN source IP -> rejected (LAN beacon only accepts private LAN sources)
	if receiver.HandlePacket(wanSrc, pktCur[:]) {
		t.Fatalf("expected public WAN source to be rejected by LAN beacon")
	}
	// 5. Valid LAN source with primary & secondary rotating InfoHashes -> accepted!
	if !receiver.HandlePacket(lanSrc, pktCur[:]) {
		t.Fatalf("expected valid primary LAN beacon to be accepted")
	}
	if !receiver.HandlePacket(lanSrc, pktPrev[:]) {
		t.Fatalf("expected valid secondary (rollover overlap) LAN beacon to be accepted")
	}
	if len(discovered) != 2 || discovered[0].String() != "192.168.125.102:51831" || discovered[1].String() != "192.168.125.102:51831" {
		t.Fatalf("unexpected discovered LAN endpoints: %v", discovered)
	}
}

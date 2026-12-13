package discovery

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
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

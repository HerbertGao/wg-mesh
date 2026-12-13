package crypto

import (
	"bytes"
	"testing"
	"time"
)

func TestDeriveNetworkKeysDomainSeparation(t *testing.T) {
	psk, err := GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	d1 := DeriveNetworkKeys(psk, "192.168.38.0/24")
	d2 := DeriveNetworkKeys(psk, "192.168.38.0/24")
	if d1 != d2 {
		t.Fatalf("derivation not deterministic")
	}
	// Ensure domain separation between derived keys
	if d1.MAC1Key == d1.NoisePSK || d1.NoisePSK == d1.WGPresharedKey || d1.MAC1Key == d1.WGPresharedKey {
		t.Fatalf("derived keys must be domain separated")
	}
	if bytes.Equal(d1.InfoHash[:], psk[:20]) {
		t.Fatalf("info_hash must not equal raw psk")
	}
	// Different subnet -> different derived keys
	dOtherSubnet := DeriveNetworkKeys(psk, "192.168.39.0/24")
	if d1.InfoHash == dOtherSubnet.InfoHash {
		t.Fatalf("different subnets should produce different info_hash")
	}
}

func TestNoiseXXpsk0HandshakeAndReplayProtection(t *testing.T) {
	psk, _ := GeneratePSK()
	netKeys := DeriveNetworkKeys(psk, "192.168.38.0/24")

	privA, pubA, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	privB, pubB, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	// 1. A -> B: Msg1
	hsA, msg1, err := NewInitiatorHandshake(privA, pubA, netKeys, 1001)
	if err != nil {
		t.Fatalf("CreateMsg1: %v", err)
	}

	// Verify wrong PSK is rejected immediately via MAC1!
	wrongPSK, _ := GeneratePSK()
	wrongNetKeys := DeriveNetworkKeys(wrongPSK, "192.168.38.0/24")
	if VerifyMAC1(wrongNetKeys.MAC1Key, msg1) {
		t.Fatalf("wrong PSK must fail MAC1")
	}
	if _, _, _, err := ConsumeMsg1AndCreateMsg2(privB, pubB, wrongNetKeys, 2001, msg1); err != ErrMAC1Failed {
		t.Fatalf("expected ErrMAC1Failed with wrong PSK, got %v", err)
	}

	// 2. B consumes Msg1 -> creates Msg2
	hsB, msg2, _, err := ConsumeMsg1AndCreateMsg2(privB, pubB, netKeys, 2001, msg1)
	if err != nil {
		t.Fatalf("ConsumeMsg1: %v", err)
	}

	// 3. A consumes Msg2 -> creates Msg3 + TransportSession
	regPayload := []byte(`{"type":"register","ip":"192.168.38.2"}`)
	msg3, sessA, err := hsA.ConsumeMsg2AndCreateMsg3(msg2, regPayload)
	if err != nil {
		t.Fatalf("ConsumeMsg2: %v", err)
	}
	if sessA.RemotePub != pubB {
		t.Fatalf("A did not authenticate B's static pubkey")
	}

	// 4. B consumes Msg3 -> TransportSession
	gotPayload, sessB, err := hsB.ConsumeMsg3(msg3)
	if err != nil {
		t.Fatalf("ConsumeMsg3: %v", err)
	}
	if sessB.RemotePub != pubA {
		t.Fatalf("B did not authenticate A's static pubkey")
	}
	if !bytes.Equal(gotPayload, regPayload) {
		t.Fatalf("payload mismatch: got %q want %q", gotPayload, regPayload)
	}

	// 5. Bidirectional encrypted transport + replay protection
	ct1 := sessA.Encrypt([]byte("hello from A"))
	pt1, err := sessB.Decrypt(ct1)
	if err != nil || string(pt1) != "hello from A" {
		t.Fatalf("decrypt A->B failed: %v %q", err, pt1)
	}
	// Replay of ct1 MUST be rejected!
	if _, err := sessB.Decrypt(ct1); err != ErrReplayDetected {
		t.Fatalf("expected ErrReplayDetected on replayed packet, got %v", err)
	}

	ct2 := sessB.Encrypt([]byte("reply from B"))
	pt2, err := sessA.Decrypt(ct2)
	if err != nil || string(pt2) != "reply from B" {
		t.Fatalf("decrypt B->A failed: %v %q", err, pt2)
	}

	// 6. TAI64N skew validation
	oldTS := TAI64N(time.Now().Add(-5 * time.Minute))
	if err := ValidateTimestamp(oldTS, time.Now()); err == nil {
		t.Fatalf("expected old TAI64N timestamp to fail validation")
	}
}

func TestReplayWindow2048_OutOfOrderHighThroughput(t *testing.T) {
	k1, _ := GeneratePSK()
	k2, _ := GeneratePSK()
	var remotePub Key
	sessSend, err := newTransportSession(10, 20, remotePub, k1, k2)
	if err != nil {
		t.Fatal(err)
	}
	sessRecv, err := newTransportSession(20, 10, remotePub, k2, k1)
	if err != nil {
		t.Fatal(err)
	}

	const total = 2600
	pkts := make([][]byte, total)
	for i := 0; i < total; i++ {
		pkts[i] = sessSend.Encrypt([]byte("payload"))
	}

	// Deliver packet 2200 first to advance window far ahead
	if _, err := sessRecv.Decrypt(pkts[2200]); err != nil {
		t.Fatalf("decrypt leading pkt 2200 failed: %v", err)
	}
	// Packet 700 (1500 behind leading edge, inside 2048 window — would fail old 64-pkt window!) MUST succeed
	if _, err := sessRecv.Decrypt(pkts[700]); err != nil {
		t.Fatalf("expected pkt 700 (1500 behind) to succeed inside 2048 replay window, got %v", err)
	}
	// Duplicate of packet 700 MUST fail
	if _, err := sessRecv.Decrypt(pkts[700]); err != ErrReplayDetected {
		t.Fatalf("expected duplicate pkt 700 to fail with ErrReplayDetected, got %v", err)
	}
	// Packet 152 (2048 behind leading edge, outside 2048 window) MUST fail
	if _, err := sessRecv.Decrypt(pkts[152]); err != ErrReplayDetected {
		t.Fatalf("expected pkt 152 (2048 behind) to fail with ErrReplayDetected, got %v", err)
	}
	// Packet 153 (2047 behind leading edge, exact boundary inside window) MUST succeed
	if _, err := sessRecv.Decrypt(pkts[153]); err != nil {
		t.Fatalf("expected pkt 153 (2047 behind) to succeed, got %v", err)
	}
	// Advance to 2599 and ensure boundary shifts properly
	if _, err := sessRecv.Decrypt(pkts[2599]); err != nil {
		t.Fatalf("decrypt 2599 failed: %v", err)
	}
	if _, err := sessRecv.Decrypt(pkts[551]); err != ErrReplayDetected {
		t.Fatalf("expected pkt 551 (2048 behind 2599) to fail, got %v", err)
	}
	if _, err := sessRecv.Decrypt(pkts[552]); err != nil {
		t.Fatalf("expected pkt 552 (2047 behind 2599) to succeed, got %v", err)
	}
}

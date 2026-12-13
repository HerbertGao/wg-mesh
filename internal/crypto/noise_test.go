package crypto

import (
	"bytes"
	"testing"
	"time"
)

func TestDeriveNetworkKeysDomainSeparationAndRotatingInfoHash(t *testing.T) {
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
	if d1.MAC1Key == d1.NoisePSK || d1.NoisePSK == d1.WGPresharedKey || d1.MAC1Key == d1.WGPresharedKey || d1.InfoHashKey == d1.MAC1Key {
		t.Fatalf("derived keys must be domain separated")
	}
	if bytes.Equal(d1.InfoHash[:], psk[:20]) {
		t.Fatalf("info_hash must not equal raw psk")
	}
	// Different subnet -> different derived keys
	dOtherSubnet := DeriveNetworkKeys(psk, "192.168.39.0/24")
	if d1.InfoHash == dOtherSubnet.InfoHash || d1.InfoHashKey == dOtherSubnet.InfoHashKey {
		t.Fatalf("different subnets should produce different info_hash")
	}

	// Rotating InfoHash changes cleanly across epochs and overlaps pre-warm/grace smoothly
	tDay1Mid := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	tDay1PreWarm := time.Date(2026, 12, 13, 23, 30, 0, 0, time.UTC)
	tDay2Grace := time.Date(2026, 12, 14, 0, 30, 0, 0, time.UTC)
	tDay2Mid := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

	cur1, prev1 := d1.RotatingInfoHash(tDay1Mid, DefaultInfoHashRotationWindow)
	cur2, prev2 := d1.RotatingInfoHash(tDay2Mid, DefaultInfoHashRotationWindow)
	if cur1 == prev1 || cur1 == cur2 || cur1 == d1.InfoHash {
		t.Fatalf("rotating info_hash must differ across epochs and from static info_hash")
	}
	if prev2 != cur1 {
		t.Fatalf("next epoch prev must match current epoch for seamless boundary transition")
	}

	// Steady mid-day: single hash only (no secondary)
	pMid, _, hasMid := d1.ActiveInfoHashes(tDay1Mid, DefaultInfoHashRotationWindow, DefaultInfoHashOverlapWindow)
	if pMid != cur1 || hasMid {
		t.Fatalf("expected steady mid-day to announce single InfoHash only, got hasSecondary=%v", hasMid)
	}
	// Pre-warm phase (23:30 UTC): primary=Day1, secondary=Day2 (pre-warms next day 2h early!)
	pPre, sPre, hasPre := d1.ActiveInfoHashes(tDay1PreWarm, DefaultInfoHashRotationWindow, DefaultInfoHashOverlapWindow)
	if pPre != cur1 || sPre != cur2 || !hasPre {
		t.Fatalf("expected pre-warm (23:30 UTC) to dual-announce (Day1, Day2), got has=%v", hasPre)
	}
	// Grace phase (00:30 UTC): primary=Day2, secondary=Day1 (keeps Day1 reachable for lagging nodes!)
	pGrace, sGrace, hasGrace := d1.ActiveInfoHashes(tDay2Grace, DefaultInfoHashRotationWindow, DefaultInfoHashOverlapWindow)
	if pGrace != cur2 || sGrace != cur1 || !hasGrace {
		t.Fatalf("expected grace (00:30 UTC) to dual-announce (Day2, Day1), got has=%v", hasGrace)
	}
	// AcceptedInfoHashes always covers [prev, cur, next]
	acc := d1.AcceptedInfoHashes(tDay1Mid, DefaultInfoHashRotationWindow)
	if acc[0] != prev1 || acc[1] != cur1 || acc[2] != cur2 {
		t.Fatalf("AcceptedInfoHashes must cover [prev, cur, next]")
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
	// Packet 700 (1500 behind leading edge, inside 2048 window) MUST succeed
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

func TestSessionHardExpiryNonceCeilingRawMACAndMonotonicTAI64N(t *testing.T) {
	k1, _ := GeneratePSK()
	k2, _ := GeneratePSK()
	var remotePub Key
	sessA, err := newTransportSession(10, 20, remotePub, k1, k2)
	if err != nil {
		t.Fatal(err)
	}
	sessB, err := newTransportSession(20, 10, remotePub, k2, k1)
	if err != nil {
		t.Fatal(err)
	}

	// 1. RawWGMAC authenticates outer header + WG payload and rejects any tampering
	hdr := []byte{PacketRawDirectWG, 20, 0, 0, 0}
	wgPayload := make([]byte, 48)
	wgPayload[0] = 4
	copy(wgPayload[16:], []byte("test-wg-payload-for-raw-mac-ok!"))
	mac, ok := sessA.SignRawWGMAC(hdr, wgPayload)
	if !ok {
		t.Fatalf("expected SignRawWGMAC to succeed on live session")
	}
	if !sessB.VerifyRawWGMAC(hdr, wgPayload, mac[:]) {
		t.Fatalf("expected VerifyRawWGMAC to succeed with matching session key")
	}
	badPayload := append([]byte(nil), wgPayload...)
	badPayload[20] ^= 0xFF
	if sessB.VerifyRawWGMAC(hdr, badPayload, mac[:]) {
		t.Fatalf("expected tampered WG payload to fail RawWGMAC")
	}
	badMAC := mac
	badMAC[0] ^= 0x01
	if sessB.VerifyRawWGMAC(hdr, wgPayload, badMAC[:]) {
		t.Fatalf("expected tampered MAC to fail RawWGMAC")
	}

	// 2. Hard session lifetime (REJECT_AFTER_TIME)
	validPkt := sessA.Encrypt([]byte("before-expiry"))
	sessA.CreatedAt = time.Now().Add(-20 * time.Minute)
	sessB.CreatedAt = time.Now().Add(-20 * time.Minute)
	if !sessA.IsExpired() {
		t.Fatalf("expected aged session to report IsExpired=true")
	}
	if ct := sessA.Encrypt([]byte("after-expiry")); ct != nil {
		t.Fatalf("expired session must refuse to Encrypt")
	}
	if _, err := sessB.Decrypt(validPkt); err != ErrSessionExpired {
		t.Fatalf("expected ErrSessionExpired on aged session Decrypt, got %v", err)
	}
	if sessB.VerifyRawWGMAC(hdr, wgPayload, mac[:]) {
		t.Fatalf("expired session must reject RawWGMAC")
	}

	// 3. Nonce ceiling (RejectAfterMessages = 2^60)
	sessC, _ := newTransportSession(30, 40, remotePub, k1, k2)
	sessC.sendNonce = RejectAfterMessages
	if !sessC.IsExpired() || sessC.Encrypt([]byte("overflow")) != nil {
		t.Fatalf("session at RejectAfterMessages must refuse Encrypt")
	}

	// 4. TAI64N skew validation and strict local monotonicity
	oldTS := TAI64N(time.Now().Add(-5 * time.Minute))
	if err := ValidateTimestamp(oldTS, time.Now()); err == nil {
		t.Fatalf("expected old TAI64N timestamp to fail validation")
	}
	prev := NextTAI64N()
	for i := 0; i < 100; i++ {
		cur := NextTAI64N()
		if bytes.Compare(cur[:], prev[:]) <= 0 {
			t.Fatalf("NextTAI64N must be strictly monotonic: prev=%x cur=%x", prev, cur)
		}
		prev = cur
	}
}

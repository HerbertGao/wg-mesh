package mesh

import (
	"testing"
	"time"

	"github.com/vincent-163/wg-mesh/internal/crypto"
	"github.com/vincent-163/wg-mesh/internal/wg"
)

// TestNativeDirectWGStaleDeadlockFallback reproduces the mid-session native UDP blackhole bug:
// 1. Peer enters "direct" mode and initially receives traffic + completes a handshake (RxBytes grows).
// 2. Later, native WireGuard UDP (:51830) is silently blackholed while the :51831 control channel stays healthy.
// 3. Previously, RxBytes > directInitRx remained permanently true so the peer stayed deadlocked in "direct" for 8h+.
// 4. With sliding-window progress tracking, checkDirectWGStalledLocked must detect the stall promptly and back off.
func TestNativeDirectWGStaleDeadlockFallback(t *testing.T) {
	psk, err := crypto.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(Config{
		PSK:        psk,
		Hostname:   "redmi-test",
		Subnet:     "192.168.37.0/24",
		StateDir:   t.TempDir(),
		DryRunWG:   true,
		AllowRelay: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	pk := makeTestKey(77)
	t0 := time.Date(2026, 12, 24, 4, 10, 0, 0, time.UTC)

	eng.mu.Lock()
	defer eng.mu.Unlock()

	ps := eng.getOrCreatePeerLocked(pk)
	ps.ip = "192.168.37.28"
	ps.hostname = "tokyo"
	ps.linkMode = "direct"

	// T+0s: Enter direct mode with initial Rx=1000 and fresh handshake.
	ws0 := wg.PeerRuntimeStats{
		PublicKey:       pk.Base64(),
		Endpoint:        "101.32.101.46:51830",
		LatestHandshake: t0,
		RxBytes:         1000,
	}
	if stalled := eng.checkDirectWGStalledLocked(pk, ps, ws0, true, false, true, false, t0); stalled {
		t.Fatal("must not stall immediately upon entering direct mode")
	}

	// T+30s: Traffic flows normally (Rx 1000 -> 5000) and handshake renews at T+30s.
	t1 := t0.Add(30 * time.Second)
	ws1 := wg.PeerRuntimeStats{
		PublicKey:       pk.Base64(),
		Endpoint:        "101.32.101.46:51830",
		LatestHandshake: t1,
		RxBytes:         5000,
	}
	if stalled := eng.checkDirectWGStalledLocked(pk, ps, ws1, true, false, true, false, t1); stalled {
		t.Fatal("must not stall while RxBytes and handshake are advancing")
	}
	if ps.directInitRx != 5000 || !ps.directLastProgressAt.Equal(t1) {
		t.Fatalf("expected sliding baseline updated to rx=5000 at t1, got rx=%d at %v", ps.directInitRx, ps.directLastProgressAt)
	}

	// T+90s (60s after last progress, handshake 60s old): still within grace window (<75s progress, <150s hs).
	t2 := t0.Add(90 * time.Second)
	if stalled := eng.checkDirectWGStalledLocked(pk, ps, ws1, true, false, true, false, t2); stalled {
		t.Fatal("must not false-positive stall while handshake is 60s old")
	}

	// T+160s (130s after last progress, handshake 130s old, idle Tx): still healthy idle WG tunnel.
	t3 := t0.Add(160 * time.Second)
	if stalled := eng.checkDirectWGStalledLocked(pk, ps, ws1, true, false, true, false, t3); stalled {
		t.Fatal("must not false-positive stall while idle handshake is < 215s old")
	}

	// T+205s (175s after last progress, handshake 175s old < 180s WG REJECT_AFTER_TIME, idle Tx):
	// WireGuard idle keepalives are 0-byte and do not rekey until ~180s -> must NOT false-positive!
	t3b := t0.Add(205 * time.Second)
	if stalled := eng.checkDirectWGStalledLocked(pk, ps, ws1, true, false, true, false, t3b); stalled {
		t.Fatal("must not false-positive stall on idle tunnel at 175s (before WG 180s REJECT_AFTER_TIME rekey)")
	}

	// T+250s (220s after last progress AND 220s since last handshake >= 215s):
	// Native UDP is now undeniably dead -> MUST detect stall and set flat short cooldown!
	t4 := t0.Add(250 * time.Second)
	if stalled := eng.checkDirectWGStalledLocked(pk, ps, ws1, true, false, true, false, t4); !stalled {
		t.Fatal("expected native direct WG stall detection once idle handshake >= 215s and progress >= 75s stale")
	}
	if !ps.directWGFailedUntil.Equal(t4.Add(directWGBackoffDuration)) || !ps.directWGFailedAt.Equal(t4) {
		t.Fatalf("expected flat %v cooldown with directWGFailedAt=t4, got until=%v at=%v",
			directWGBackoffDuration, ps.directWGFailedUntil.Sub(t4), ps.directWGFailedAt)
	}
	if !ps.directEnteredAt.IsZero() || !ps.directLastProgressAt.IsZero() {
		t.Fatalf("expected directEnteredAt and directLastProgressAt cleared after backoff")
	}

	// Active-traffic blackhole test: when TxBytes grows (>256B) with 0 Rx/HS progress for >=75s,
	// detect stall promptly even while handshake is only 80s old!
	ps.directWGFailedAt = time.Time{}
	ps.directWGFailedUntil = time.Time{}
	t5 := t4.Add(10 * time.Second)
	wsActive0 := wg.PeerRuntimeStats{
		PublicKey:       pk.Base64(),
		Endpoint:        "101.32.101.46:51830",
		LatestHandshake: t5,
		RxBytes:         5000,
		TxBytes:         5000,
	}
	if stalled := eng.checkDirectWGStalledLocked(pk, ps, wsActive0, true, false, true, false, t5); stalled {
		t.Fatal("must not stall immediately upon re-entering direct mode")
	}
	t6 := t5.Add(80 * time.Second)
	wsActiveStall := wsActive0
	wsActiveStall.TxBytes = 6024
	if stalled := eng.checkDirectWGStalledLocked(pk, ps, wsActiveStall, true, false, true, false, t6); !stalled {
		t.Fatal("expected active-TX native WG blackhole (TxBytes +1024B, 0 Rx/HS for 80s) to trigger stall immediately")
	}
}

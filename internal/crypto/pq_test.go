package crypto

import (
	"bytes"
	"path/filepath"
	"testing"
)

func TestPQSingleMTUSizesAndFull1RTTHandshake(t *testing.T) {
	// Enforce strict single-MTU wire sizes (even with +62B relay framing <= 1444B IPv6 PPPoE!)
	if PQBootstrapInitSize != 1303 || PQBootstrapRespSize != 1188 {
		t.Fatalf("unexpected bootstrap sizes: init=%d resp=%d", PQBootstrapInitSize, PQBootstrapRespSize)
	}
	if PQInitSize != 1367 || PQRespSize != 1220 {
		t.Fatalf("unexpected PQ full sizes: init=%d resp=%d", PQInitSize, PQRespSize)
	}
	if PQInitSize+62 > 1444 {
		t.Fatalf("relayed PQInit %d exceeds IPv6 PPPoE single MTU 1444", PQInitSize+62)
	}
	if PQRespSize > 1232 {
		t.Fatalf("PQResp %d exceeds IPv6 minimum MTU payload 1232", PQRespSize)
	}

	psk, err := GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	netKeys := DeriveNetworkKeys(psk, "192.168.38.0/24")

	_, wgPubA, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	_, wgPubB, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	idPathA := filepath.Join(dir, "a-pq-static.key")
	idA, err := LoadOrGeneratePQIdentity(idPathA, wgPubA)
	if err != nil {
		t.Fatalf("gen idA: %v", err)
	}
	// Reloading from disk must preserve exact 32-byte PQKeyID and keys
	idAReload, err := LoadOrGeneratePQIdentity(idPathA, wgPubA)
	if err != nil {
		t.Fatalf("reload idA: %v", err)
	}
	if idAReload.PQKeyID != idA.PQKeyID || !bytes.Equal(idAReload.PKBytes, idA.PKBytes) {
		t.Fatalf("reloaded PQIdentity mismatch")
	}

	idB, err := LoadOrGeneratePQIdentity(filepath.Join(dir, "b-pq-static.key"), wgPubB)
	if err != nil {
		t.Fatalf("gen idB: %v", err)
	}

	storeA, err := NewPQKeyStore(filepath.Join(dir, "cache-a"))
	if err != nil {
		t.Fatal(err)
	}
	storeB, err := NewPQKeyStore(filepath.Join(dir, "cache-b"))
	if err != nil {
		t.Fatal(err)
	}

	// 1. Phase 0 Bootstrap 1-RTT handshake (PSK + ephemeral sntrup761 + X25519 + SHA-512)
	bsA, bootInit, err := NewPQBootstrapInitiator(idA, netKeys, 101)
	if err != nil {
		t.Fatalf("NewPQBootstrapInitiator: %v", err)
	}
	if len(bootInit) != PQBootstrapInitSize {
		t.Fatalf("bootInit len=%d want=%d", len(bootInit), PQBootstrapInitSize)
	}

	// Wrong PSK must fail MAC1 immediately
	wrongPSK, _ := GeneratePSK()
	wrongKeys := DeriveNetworkKeys(wrongPSK, "192.168.38.0/24")
	if _, _, err := ConsumePQBootstrapInit(idB, wrongKeys, 201, bootInit); err != ErrMAC1Failed {
		t.Fatalf("expected ErrMAC1Failed on wrong PSK bootstrap, got %v", err)
	}

	bootResp, bootSessB, err := ConsumePQBootstrapInit(idB, netKeys, 201, bootInit)
	if err != nil {
		t.Fatalf("ConsumePQBootstrapInit: %v", err)
	}
	if len(bootResp) != PQBootstrapRespSize {
		t.Fatalf("bootResp len=%d want=%d", len(bootResp), PQBootstrapRespSize)
	}
	bootSessA, err := bsA.ConsumePQBootstrapResp(bootResp)
	if err != nil {
		t.Fatalf("ConsumePQBootstrapResp: %v", err)
	}
	if !bootSessA.IsBootstrap || !bootSessB.IsBootstrap {
		t.Fatalf("expected IsBootstrap=true")
	}
	if bootSessA.RemotePQKeyID != idB.PQKeyID || bootSessB.RemotePQKeyID != idA.PQKeyID {
		t.Fatalf("bootstrap did not exchange 32-byte PQKeyIDs")
	}
	// Verify bootstrap channel encrypts/decrypts properly
	ctBoot := bootSessA.Encrypt([]byte("pk-chunk-test"))
	ptBoot, err := bootSessB.Decrypt(ctBoot)
	if err != nil || string(ptBoot) != "pk-chunk-test" {
		t.Fatalf("bootstrap transport failed: %v %q", err, ptBoot)
	}

	// 2. Verify 32-byte digest & pin enforcement in PQKeyStore
	badPK := pkClone(idB.PKBytes)
	badPK[1234] ^= 0x01
	if _, err := storeA.Put(idB.PQKeyID, wgPubB, badPK); err == nil {
		t.Fatalf("expected tampered McEliece PK to fail 32-byte SHA-512 verification")
	}
	storeA.PinWGPub(wgPubB, idB.PQKeyID)
	fakeID, _ := GeneratePQIdentity(wgPubB)
	if _, err := storeA.Put(fakeID.PQKeyID, wgPubB, fakeID.PKBytes); err == nil {
		t.Fatalf("expected mismatched pinned 32-byte PQKeyID to be rejected")
	}

	// Store B's PK in storeA (NOT yet A's PK in storeB) -> verify ErrUnknownRemotePQKey!
	cachedB, err := storeA.Put(idB.PQKeyID, wgPubB, idB.PKBytes)
	if err != nil {
		t.Fatalf("storeA.Put(B): %v", err)
	}
	hsA0, pqInit0, err := NewPQInitiatorHandshake(idA, cachedB, netKeys, 301)
	if err != nil {
		t.Fatalf("NewPQInitiatorHandshake: %v", err)
	}
	if len(pqInit0) != PQInitSize {
		t.Fatalf("pqInit0 len=%d want=%d", len(pqInit0), PQInitSize)
	}
	if _, _, gotID, err := ConsumePQInitAndCreateResp(idB, storeB, netKeys, 401, pqInit0); err != ErrUnknownRemotePQKey || gotID != idA.PQKeyID {
		t.Fatalf("expected ErrUnknownRemotePQKey with initPQID=A, got err=%v id=%s", err, gotID.Short())
	}
	_ = hsA0

	// Now store A's PK in storeB and verify disk reload of cache-a!
	if _, err := storeB.Put(idA.PQKeyID, wgPubA, idA.PKBytes); err != nil {
		t.Fatalf("storeB.Put(A): %v", err)
	}
	storeAReload, err := NewPQKeyStore(filepath.Join(dir, "cache-a"))
	if err != nil {
		t.Fatal(err)
	}
	cachedBReload, ok := storeAReload.GetByPQID(idB.PQKeyID)
	if !ok || cachedBReload.WGPub != wgPubB {
		t.Fatalf("reloaded PQKeyStore missing cached B")
	}

	// 3. Phase 1 Full 1-RTT Single-MTU Handshake (sntrup761 + mceliece348864f + X25519 + SHA-512)
	hsA, pqInit, err := NewPQInitiatorHandshake(idA, cachedBReload, netKeys, 501)
	if err != nil {
		t.Fatalf("NewPQInitiatorHandshake: %v", err)
	}
	pqResp, sessB, gotInitID, err := ConsumePQInitAndCreateResp(idB, storeB, netKeys, 601, pqInit)
	if err != nil {
		t.Fatalf("ConsumePQInitAndCreateResp: %v", err)
	}
	if gotInitID != idA.PQKeyID || len(pqResp) != PQRespSize {
		t.Fatalf("unexpected pqResp len=%d initID=%s", len(pqResp), gotInitID.Short())
	}
	sessA, err := hsA.ConsumePQResp(pqResp)
	if err != nil {
		t.Fatalf("ConsumePQResp: %v", err)
	}
	if !sessA.IsPQFull || !sessB.IsPQFull {
		t.Fatalf("expected IsPQFull=true")
	}
	if sessA.WGPairPSK.IsZero() || sessA.WGPairPSK != sessB.WGPairPSK {
		t.Fatalf("per-peer PQ WGPairPSK mismatch: A=%s B=%s", sessA.WGPairPSK.Short(), sessB.WGPairPSK.Short())
	}

	// Bidirectional encrypted transport + replay protection
	ct1 := sessA.Encrypt([]byte("pq-hello-1rtt"))
	pt1, err := sessB.Decrypt(ct1)
	if err != nil || string(pt1) != "pq-hello-1rtt" {
		t.Fatalf("PQ decrypt A->B failed: %v %q", err, pt1)
	}
	if _, err := sessB.Decrypt(ct1); err != ErrReplayDetected {
		t.Fatalf("expected ErrReplayDetected, got %v", err)
	}
	ct2 := sessB.Encrypt([]byte("pq-reply-1rtt"))
	pt2, err := sessA.Decrypt(ct2)
	if err != nil || string(pt2) != "pq-reply-1rtt" {
		t.Fatalf("PQ decrypt B->A failed: %v %q", err, pt2)
	}

	// 4. Imposter test: attacker knows mesh PSK AND claims idA.PQKeyID, but lacks idA.SK!
	fakeA := &PQIdentity{
		WGPub:   idA.WGPub,
		PQKeyID: idA.PQKeyID, // impersonating A's 32B ID!
		SK:      fakeID.SK,   // wrong McEliece SK!
		PK:      idA.PK,
		PKBytes: idA.PKBytes,
	}
	hsImp, impInit, err := NewPQInitiatorHandshake(fakeA, cachedBReload, netKeys, 701)
	if err != nil {
		t.Fatal(err)
	}
	impResp, sessBImp, _, err := ConsumePQInitAndCreateResp(idB, storeB, netKeys, 801, impInit)
	if err != nil {
		t.Fatal(err)
	}
	sessImp, err := hsImp.ConsumePQResp(impResp)
	if err != nil {
		t.Fatal(err)
	}
	// Implicit rejection in Classic McEliece means imposter derives completely different keys!
	if sessImp.WGPairPSK == sessBImp.WGPairPSK {
		t.Fatalf("imposter without McEliece SK must NOT derive matching WGPairPSK!")
	}
	if _, err := sessBImp.Decrypt(sessImp.Encrypt([]byte("spoofed"))); err == nil {
		t.Fatalf("imposter without McEliece SK must NOT decrypt/encrypt valid transport packets!")
	}
}

package crypto

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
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

	wgPrivA, wgPubA, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	wgPrivB, wgPubB, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	idPathA := filepath.Join(dir, "a-pq-static.key")
	idA, err := LoadOrGeneratePQIdentity(idPathA, wgPrivA, wgPubA)
	if err != nil {
		t.Fatalf("gen idA: %v", err)
	}
	// Reloading from disk must preserve exact 32-byte PQKeyID and keys
	idAReload, err := LoadOrGeneratePQIdentity(idPathA, wgPrivA, wgPubA)
	if err != nil {
		t.Fatalf("reload idA: %v", err)
	}
	if idAReload.PQKeyID != idA.PQKeyID || !bytes.Equal(idAReload.PKBytes, idA.PKBytes) {
		t.Fatalf("reloaded PQIdentity mismatch")
	}

	idB, err := LoadOrGeneratePQIdentity(filepath.Join(dir, "b-pq-static.key"), wgPrivB, wgPubB)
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

	// 1. Phase 0 Bootstrap 1-RTT handshake (PSK + ephemeral sntrup761 + hybrid static X25519 + SHA-512)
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
	if _, _, _, err := ConsumePQBootstrapInit(idB, wrongKeys, 201, bootInit); err != ErrMAC1Failed {
		t.Fatalf("expected ErrMAC1Failed on wrong PSK bootstrap, got %v", err)
	}

	// Tampering senderIndex in Msg1 (and recomputing MAC1 with known PSK) must break AEAD due to transcript binding!
	tamperedBootInit := append([]byte(nil), bootInit...)
	tamperedBootInit[1] ^= 0x01
	tamperedBootInit = appendPQMAC1(netKeys.MAC1Key, tamperedBootInit[:len(tamperedBootInit)-MAC1Size])
	if _, _, _, err := ConsumePQBootstrapInit(idB, netKeys, 201, tamperedBootInit); err != ErrDecryptFailed {
		t.Fatalf("expected ErrDecryptFailed on tampered localIndex in Phase 0 Msg1, got %v", err)
	}

	bootResp, bootSessB, _, err := ConsumePQBootstrapInit(idB, netKeys, 201, bootInit)
	if err != nil {
		t.Fatalf("ConsumePQBootstrapInit: %v", err)
	}
	if len(bootResp) != PQBootstrapRespSize {
		t.Fatalf("bootResp len=%d want=%d", len(bootResp), PQBootstrapRespSize)
	}
	bootSessA, _, err := bsA.ConsumePQBootstrapResp(bootResp)
	if err != nil {
		t.Fatalf("ConsumePQBootstrapResp: %v", err)
	}
	if !bootSessA.IsBootstrap || !bootSessB.IsBootstrap {
		t.Fatalf("expected IsBootstrap=true")
	}
	if bootSessA.RemotePQKeyID != idB.PQKeyID || bootSessB.RemotePQKeyID != idA.PQKeyID {
		t.Fatalf("bootstrap did not exchange 32-byte PQKeyIDs")
	}
	ctBoot := bootSessA.Encrypt([]byte("pk-chunk-test"))
	ptBoot, err := bootSessB.Decrypt(ctBoot)
	if err != nil || string(ptBoot) != "pk-chunk-test" {
		t.Fatalf("bootstrap transport failed: %v %q", err, ptBoot)
	}

	// 1b. Phase 0 X25519 Static Ownership Proof: attacker holding PSK tries to impersonate A's WGPub without wgPrivA!
	evilPriv, _, _ := GenerateKeyPair()
	imposterBootID := &PQIdentity{
		WGPriv:  evilPriv,   // wrong X25519 private key!
		WGPub:   idA.WGPub,  // claiming victim A's WGPub!
		PQKeyID: idA.PQKeyID,
		SK:      idA.SK,
		PK:      idA.PK,
		PKBytes: idA.PKBytes,
	}
	bsImp, impBootInit, err := NewPQBootstrapInitiator(imposterBootID, netKeys, 102)
	if err != nil {
		t.Fatal(err)
	}
	impBootResp, _, _, err := ConsumePQBootstrapInit(idB, netKeys, 202, impBootInit)
	if err != nil {
		t.Fatalf("responder processes init: %v", err)
	}
	if _, _, err := bsImp.ConsumePQBootstrapResp(impBootResp); err == nil {
		t.Fatalf("Phase 0 imposter without victim's X25519 WGPriv MUST fail to decrypt Msg2!")
	}

	// 2. Verify 32-byte digest & pin enforcement in PQKeyStore (including zero PQKeyID rejection!)
	badPK := pkClone(idB.PKBytes)
	badPK[1234] ^= 0x01
	if _, err := storeA.Put(idB.PQKeyID, wgPubB, badPK); err == nil {
		t.Fatalf("expected tampered McEliece PK to fail 32-byte SHA-512 verification")
	}
	storeA.PinWGPub(wgPubB, idB.PQKeyID)
	storeA.PinIP("192.168.38.2", idB.PQKeyID)
	if err := storeA.CheckIPPin("192.168.38.2", Key{}); err == nil {
		t.Fatalf("expected zero PQKeyID to be rejected when IP pin exists")
	}
	fakeID, _ := GeneratePQIdentity(wgPrivB, wgPubB)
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
	if _, _, gotID, _, err := ConsumePQInitAndCreateResp(idB, storeB, netKeys, 401, pqInit0); err != ErrUnknownRemotePQKey || gotID != idA.PQKeyID {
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

	// 3. Phase 1 Full 1-RTT Single-MTU Handshake (sntrup761 + mceliece348864f + hybrid static X25519 + SHA-512)
	hsA, pqInit, err := NewPQInitiatorHandshake(idA, cachedBReload, netKeys, 501)
	if err != nil {
		t.Fatalf("NewPQInitiatorHandshake: %v", err)
	}
	// Tampering senderIndex in Phase 1 Msg1 must fail AEAD due to transcript binding!
	tamperedPQInit := append([]byte(nil), pqInit...)
	tamperedPQInit[1] ^= 0x01
	tamperedPQInit = appendPQMAC1(netKeys.MAC1Key, tamperedPQInit[:len(tamperedPQInit)-MAC1Size])
	if _, _, _, _, err := ConsumePQInitAndCreateResp(idB, storeB, netKeys, 601, tamperedPQInit); err != ErrDecryptFailed {
		t.Fatalf("expected ErrDecryptFailed on tampered localIndex in Phase 1 Msg1, got %v", err)
	}

	pqResp, sessB, gotInitID, _, err := ConsumePQInitAndCreateResp(idB, storeB, netKeys, 601, pqInit)
	if err != nil {
		t.Fatalf("ConsumePQInitAndCreateResp: %v", err)
	}
	if gotInitID != idA.PQKeyID || len(pqResp) != PQRespSize {
		t.Fatalf("unexpected pqResp len=%d initID=%s", len(pqResp), gotInitID.Short())
	}
	sessA, _, err := hsA.ConsumePQResp(pqResp)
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

	// 4a. Imposter test (lacks McEliece SK, even if it had wgPrivA):
	fakeAMc := &PQIdentity{
		WGPriv:  idA.WGPriv,
		WGPub:   idA.WGPub,
		PQKeyID: idA.PQKeyID,
		SK:      fakeID.SK, // wrong McEliece SK!
		PK:      idA.PK,
		PKBytes: idA.PKBytes,
	}
	hsImp, impInit, err := NewPQInitiatorHandshake(fakeAMc, cachedBReload, netKeys, 701)
	if err != nil {
		t.Fatal(err)
	}
	impResp, sessBImp, _, _, err := ConsumePQInitAndCreateResp(idB, storeB, netKeys, 801, impInit)
	if err != nil {
		t.Fatal(err)
	}
	sessImp, _, err := hsImp.ConsumePQResp(impResp)
	if err != nil {
		t.Fatal(err)
	}
	if sessImp.WGPairPSK == sessBImp.WGPairPSK {
		t.Fatalf("imposter without McEliece SK must NOT derive matching WGPairPSK!")
	}
	if _, err := sessBImp.Decrypt(sessImp.Encrypt([]byte("spoofed"))); err == nil {
		t.Fatalf("imposter without McEliece SK must NOT decrypt/encrypt valid transport packets!")
	}

	// 4b. Hybrid X25519 Imposter test (even if it had McEliece SK, lacks X25519 wgPrivA!):
	fakeAX := &PQIdentity{
		WGPriv:  evilPriv, // wrong X25519 WGPriv!
		WGPub:   idA.WGPub,
		PQKeyID: idA.PQKeyID,
		SK:      idA.SK,
		PK:      idA.PK,
		PKBytes: idA.PKBytes,
	}
	hsImpX, impInitX, err := NewPQInitiatorHandshake(fakeAX, cachedBReload, netKeys, 702)
	if err != nil {
		t.Fatal(err)
	}
	impRespX, _, _, _, err := ConsumePQInitAndCreateResp(idB, storeB, netKeys, 802, impInitX)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := hsImpX.ConsumePQResp(impRespX); err == nil {
		t.Fatalf("imposter without X25519 WGPriv must fail Phase 1 Msg2 decryption (ssX mismatch)!")
	}
}

func TestPQSecurity_ForgedRespPreservesPendingStateAndZero(t *testing.T) {
	psk, _ := GeneratePSK()
	netKeys := DeriveNetworkKeys(psk, "192.168.38.0/24")

	wgPrivA, wgPubA, _ := GenerateKeyPair()
	wgPrivB, wgPubB, _ := GenerateKeyPair()
	idA, err := GeneratePQIdentity(wgPrivA, wgPubA)
	if err != nil {
		t.Fatal(err)
	}
	idB, err := GeneratePQIdentity(wgPrivB, wgPubB)
	if err != nil {
		t.Fatal(err)
	}
	storeA, _ := NewPQKeyStore("")
	storeB, _ := NewPQKeyStore("")
	cachedB, err := storeA.Put(idB.PQKeyID, wgPubB, idB.PKBytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := storeB.Put(idA.PQKeyID, wgPubA, idA.PKBytes); err != nil {
		t.Fatal(err)
	}

	// 1. Phase 0: forged MAC1-valid PacketPQBootstrapResp must NOT corrupt pending PQBootstrapState!
	bsA, bootInit, err := NewPQBootstrapInitiator(idA, netKeys, 1111)
	if err != nil {
		t.Fatal(err)
	}
	realBootResp, bootSessB, _, err := ConsumePQBootstrapInit(idB, netKeys, 2222, bootInit)
	if err != nil {
		t.Fatal(err)
	}
	forgedBootResp := append([]byte(nil), realBootResp...)
	forgedBootResp[len(forgedBootResp)-MAC1Size-1] ^= 0xFF // corrupt AEAD ciphertext/tag
	forgedBootResp = appendPQMAC1(netKeys.MAC1Key, forgedBootResp[:len(forgedBootResp)-MAC1Size])

	if _, _, err := bsA.ConsumePQBootstrapResp(forgedBootResp); err == nil {
		t.Fatalf("expected forged Phase 0 response to fail AEAD verification")
	}
	// Real response arriving afterwards MUST still succeed!
	bootSessA, _, err := bsA.ConsumePQBootstrapResp(realBootResp)
	if err != nil {
		t.Fatalf("forged Phase 0 response corrupted pending PQBootstrapState; real response failed: %v", err)
	}
	if pt, err := bootSessB.Decrypt(bootSessA.Encrypt([]byte("boot-ok"))); err != nil || string(pt) != "boot-ok" {
		t.Fatalf("Phase 0 transport failed after forged response recovery: %v %q", err, pt)
	}

	// 2. Phase 1: forged MAC1-valid PacketPQResp must NOT corrupt pending PQHandshakeState!
	hsA, pqInit, err := NewPQInitiatorHandshake(idA, cachedB, netKeys, 3333)
	if err != nil {
		t.Fatal(err)
	}
	realPQResp, sessB, _, _, err := ConsumePQInitAndCreateResp(idB, storeB, netKeys, 4444, pqInit)
	if err != nil {
		t.Fatal(err)
	}
	forgedPQResp := append([]byte(nil), realPQResp...)
	forgedPQResp[len(forgedPQResp)-MAC1Size-1] ^= 0xFF // corrupt AEAD ciphertext/tag
	forgedPQResp = appendPQMAC1(netKeys.MAC1Key, forgedPQResp[:len(forgedPQResp)-MAC1Size])

	if _, _, err := hsA.ConsumePQResp(forgedPQResp); err == nil {
		t.Fatalf("expected forged Phase 1 response to fail AEAD verification")
	}
	// Real response arriving afterwards MUST still succeed!
	sessA, _, err := hsA.ConsumePQResp(realPQResp)
	if err != nil {
		t.Fatalf("forged Phase 1 response corrupted pending PQHandshakeState; real response failed: %v", err)
	}
	if sessA.WGPairPSK != sessB.WGPairPSK {
		t.Fatalf("WGPairPSK mismatch after forged response recovery")
	}

	// 3. Exported Zero() wipes ephemeral keys and marks state completed
	bsExpire, _, err := NewPQBootstrapInitiator(idA, netKeys, 5555)
	if err != nil {
		t.Fatal(err)
	}
	bsExpire.Zero()
	if !bsExpire.ephX25519SK.IsZero() {
		t.Fatalf("expected PQBootstrapState.Zero() to wipe ephX25519SK")
	}
	if _, _, err := bsExpire.ConsumePQBootstrapResp(realBootResp); err == nil {
		t.Fatalf("expected zeroed PQBootstrapState to reject responses")
	}

	hsExpire, _, err := NewPQInitiatorHandshake(idA, cachedB, netKeys, 6666)
	if err != nil {
		t.Fatal(err)
	}
	hsExpire.Zero()
	if !hsExpire.ephX25519SK.IsZero() {
		t.Fatalf("expected PQHandshakeState.Zero() to wipe ephX25519SK")
	}
	if _, _, err := hsExpire.ConsumePQResp(realPQResp); err == nil {
		t.Fatalf("expected zeroed PQHandshakeState to reject responses")
	}
}

func TestPQKeyStore_BoundedEvictionProtectsPinned(t *testing.T) {
	dir := t.TempDir()
	store, err := NewPQKeyStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	store.SetMaxEntries(3)

	// Reuse one valid McEliece PK with distinct WGPubs -> unique valid PQKeyIDs without 5x keygen overhead.
	privBase, pubBase, _ := GenerateKeyPair()
	baseID, err := GeneratePQIdentity(privBase, pubBase)
	if err != nil {
		t.Fatal(err)
	}
	makePeer := func() (Key, Key) {
		_, pub, _ := GenerateKeyPair()
		return pub, ComputePQKeyID(pub, baseID.PKBytes)
	}

	pubPinned, idPinned := makePeer()
	pubOld, idOld := makePeer()
	pubMid, idMid := makePeer()
	pubNew, idNew := makePeer()
	pubOverflow, idOverflow := makePeer()

	// Pin pubPinned BEFORE inserting so it is protected from eviction.
	store.PinWGPub(pubPinned, idPinned)
	if _, err := store.Put(idPinned, pubPinned, baseID.PKBytes); err != nil {
		t.Fatalf("Put pinned: %v", err)
	}
	time.Sleep(5 * time.Millisecond)
	if _, err := store.Put(idOld, pubOld, baseID.PKBytes); err != nil {
		t.Fatalf("Put old: %v", err)
	}
	time.Sleep(5 * time.Millisecond)
	if _, err := store.Put(idMid, pubMid, baseID.PKBytes); err != nil {
		t.Fatalf("Put mid: %v", err)
	}
	time.Sleep(5 * time.Millisecond)

	// Store is now at maxEntries=3 (pinned, old, mid). Inserting pubNew MUST evict pubOld (oldest unpinned)
	// from BOTH memory and disk, while preserving pubPinned and pubMid!
	if _, err := store.Put(idNew, pubNew, baseID.PKBytes); err != nil {
		t.Fatalf("Put new (should evict oldest unpinned): %v", err)
	}
	if store.Count() != 3 {
		t.Fatalf("expected store count=3 after eviction, got %d", store.Count())
	}
	if !store.HasPQID(idPinned) {
		t.Fatalf("pinned peer was evicted!")
	}
	if store.HasPQID(idOld) {
		t.Fatalf("oldest unpinned peer should have been evicted from memory")
	}
	if !store.HasPQID(idMid) || !store.HasPQID(idNew) {
		t.Fatalf("newer peers should remain cached")
	}
	if _, err := os.Stat(filepath.Join(dir, idOld.Hex()+".pk")); !os.IsNotExist(err) {
		t.Fatalf("evicted peer's .pk file was not removed from disk: %v", err)
	}

	// Now pin all 3 remaining entries (by WGPub and IP) and verify a 4th Put is rejected with ErrPQKeyStoreFull
	// without leaving an orphan .pk file on disk!
	store.PinWGPub(pubMid, idMid)
	store.PinIP("192.168.38.99", idNew)
	if _, err := store.Put(idOverflow, pubOverflow, baseID.PKBytes); err != ErrPQKeyStoreFull {
		t.Fatalf("expected ErrPQKeyStoreFull when all cached entries are pinned, got %v", err)
	}
	if store.HasPQID(idOverflow) {
		t.Fatalf("overflow peer must not be inserted into full pinned store")
	}
	if _, err := os.Stat(filepath.Join(dir, idOverflow.Hex()+".pk")); !os.IsNotExist(err) {
		t.Fatalf("rejected overflow peer must not leave orphan .pk file on disk")
	}
}

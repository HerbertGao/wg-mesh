package crypto

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/katzenpost/circl/kem"
	"github.com/katzenpost/circl/kem/mceliece/mceliece348864f"
	"github.com/katzenpost/sntrup761"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// Post-Quantum wire packet types (disjoint from 'd'=0x64 DHT).
	PacketPQBootstrapInit byte = 0x05 // Phase 0: 1-RTT PSK + ephemeral sntrup761 + hybrid X25519 Init (1303 B)
	PacketPQBootstrapResp byte = 0x06 // Phase 0: 1-RTT PSK + ephemeral sntrup761 + hybrid X25519 Resp (1188 B)
	PacketPQInit          byte = 0x07 // Phase 1: 1-RTT Single-MTU Full PQ + Hybrid X25519 Init (1367 B)
	PacketPQResp          byte = 0x08 // Phase 1: 1-RTT Single-MTU Full PQ + Hybrid X25519 Resp (1220 B)
	PacketPQNeedBootstrap byte = 0x09 // Stateless hint: responder lacks initiator's cached McEliece PK (53 B)

	// Single-layer WireGuard data-plane mux/relay packets (zero double encryption!
	// Inner WireGuard carries ChaCha20-Poly1305 + 120s-rotated post-quantum WGPairPSK.
	// Relay ingress (0x0B) carries ReceiverIndex + 8-byte keyed BLAKE2s-64 MAC to block unauthenticated
	// UDP reflection/forwarding; 0x0A (+1B) and 0x0C (+5B) keep minimal headers and NEVER mutate control state).
	PacketRawDirectWG byte = 0x0A // [1B 0x0A][raw WG packet] (+1B, 0 double crypto)
	PacketRawRelayFwd byte = 0x0B // [1B 0x0B][4B recvIdx LE][4B destShortID LE][8B MAC][raw WG packet] (+17B)
	PacketRawRelayDlv byte = 0x0C // [1B 0x0C][4B srcShortID LE][raw WG packet] (+5B, zero-copy slice from 0x0B)

	RawDirectWGHdrSize   = 1                    // 1 B
	RawRelayFwdHdrSize   = 1 + 4 + 4 + RawWGMACSize // 17 B
	RawRelayDlvHdrSize   = 1 + 4                // 5 B

	PQSuiteName = "sntrup761+mceliece348864f+x25519+chacha20poly1305+sha512"

	PQMcEliecePKSize = mceliece348864f.PublicKeySize  // 261120 B
	PQMcElieceSKSize = mceliece348864f.PrivateKeySize // 6492 B
	PQMcElieceCTSize = mceliece348864f.CiphertextSize // 96 B
	PQSNTRUPPKSize   = sntrup761.PublicKeySize        // 1158 B
	PQSNTRUPCTSize   = sntrup761.CiphertextSize       // 1039 B

	// Exact single-MTU wire packet sizes (all fit in 1 RTT and a single 1500/1492 MTU, even when relayed!).
	PQBootstrapInitSize = 1 + 4 + PQSNTRUPPKSize + KeySize + (KeySize + KeySize + TAI64NSize + AEADTagSize) + MAC1Size          // 1303 B
	PQBootstrapRespSize = 1 + 4 + 4 + PQSNTRUPCTSize + KeySize + (KeySize + KeySize + TAI64NSize + AEADTagSize) + MAC1Size      // 1188 B
	PQInitSize          = 1 + 4 + PQSNTRUPPKSize + KeySize + PQMcElieceCTSize + (KeySize + TAI64NSize + AEADTagSize) + MAC1Size // 1367 B
	PQRespSize          = 1 + 4 + 4 + PQSNTRUPCTSize + KeySize + (PQMcElieceCTSize + TAI64NSize + AEADTagSize) + MAC1Size       // 1220 B
	PQNeedBootstrapSize = 1 + 4 + KeySize + MAC1Size                                                                            // 53 B

	pqBootstrapProtocolName = "PQWG_Bootstrap_sntrup761_25519_ChaChaPoly_SHA512_v2"
	pqFullProtocolName      = "PQWG_IKpsk2_sntrup761_mceliece348864f_25519_ChaChaPoly_SHA512_v2"
	pqPrologue              = "wg-mesh-pq-v2"

	pqIdentityFileMagic     = "WGPQID01"
	pqPubCacheFileMagic     = "WGPQPK01"
	DefaultMaxCachedPQPeers = 512
)

var (
	ErrUnknownRemotePQKey = errors.New("remote classic mceliece public key not in local cache")
	ErrPQKeyDigestInvalid = errors.New("remote classic mceliece public key does not match 32-byte key id")
	ErrPQKeyPinMismatch   = errors.New("remote peer pq key id does not match pinned 32-byte identity")
	ErrPQKeyStoreFull     = errors.New("pq public key cache full of pinned entries")
)

// --- SHA-512 Hash / HMAC / HKDF / MAC1 primitives ---

func sha512Hash32(chunks ...[]byte) Key {
	h := sha512.New()
	for _, c := range chunks {
		h.Write(c)
	}
	sum := h.Sum(nil)
	var out Key
	copy(out[:], sum[:KeySize])
	return out
}

func hmacSHA512_32(key Key, data ...[]byte) Key {
	mac := hmac.New(sha512.New, key[:])
	for _, d := range data {
		mac.Write(d)
	}
	sum := mac.Sum(nil)
	var out Key
	copy(out[:], sum[:KeySize])
	return out
}

func pqKDF2(ck Key, input []byte) (t1 Key, t2 Key) {
	prk := hmacSHA512_32(ck, input)
	defer prk.Zero()
	t1 = hmacSHA512_32(prk, []byte{0x01})
	t2 = hmacSHA512_32(prk, t1[:], []byte{0x02})
	return t1, t2
}

func pqKDF3(ck Key, input []byte) (t1 Key, t2 Key, t3 Key) {
	prk := hmacSHA512_32(ck, input)
	defer prk.Zero()
	t1 = hmacSHA512_32(prk, []byte{0x01})
	t2 = hmacSHA512_32(prk, t1[:], []byte{0x02})
	t3 = hmacSHA512_32(prk, t2[:], []byte{0x03})
	return t1, t2, t3
}

// ComputePQMAC1 computes a 16-byte SHA-512 HMAC MAC1 over a PQ control packet body.
func ComputePQMAC1(mac1Key Key, body []byte) [MAC1Size]byte {
	full := hmacSHA512_32(mac1Key, []byte("wg-mesh-pq-mac1:"), body)
	var out [MAC1Size]byte
	copy(out[:], full[:MAC1Size])
	return out
}

// VerifyPQMAC1 verifies the trailing 16-byte SHA-512 MAC1 in constant time.
func VerifyPQMAC1(mac1Key Key, pkt []byte) bool {
	if len(pkt) <= MAC1Size {
		return false
	}
	body := pkt[:len(pkt)-MAC1Size]
	got := pkt[len(pkt)-MAC1Size:]
	expected := ComputePQMAC1(mac1Key, body)
	return subtle.ConstantTimeCompare(got, expected[:]) == 1
}

func appendPQMAC1(mac1Key Key, pkt []byte) []byte {
	mac := ComputePQMAC1(mac1Key, pkt)
	return append(pkt, mac[:]...)
}

// ComputePQKeyID returns the canonical 32-byte SHA-512 commitment binding a node's
// 32-byte WireGuard X25519 public key and 261,120-byte Classic McEliece static public key.
// Configuration files and CLI flags only ever need this 32-byte fingerprint (44-char base64).
func ComputePQKeyID(wgPub Key, mcPKBytes []byte) Key {
	return sha512Hash32([]byte("wg-mesh-pq-static-v1:mceliece348864f:"), wgPub[:], mcPKBytes)
}

// ComputeShortID returns a deterministic non-zero 32-bit peer identifier for compact single-layer relay forwarding.
func ComputeShortID(wgPub Key) uint32 {
	h := sha512Hash32([]byte("wg-mesh-short-id-v1:"), wgPub[:])
	id := binary.LittleEndian.Uint32(h[:4])
	if id == 0 {
		id = 1
	}
	return id
}

type pqSymmetricState struct {
	ck     Key
	h      Key
	k      Key
	hasKey bool
	nonce  uint64
}

func newPQSymmetricState(protocolName string) *pqSymmetricState {
	ss := &pqSymmetricState{}
	ss.ck = sha512Hash32([]byte(protocolName))
	ss.h = sha512Hash32(ss.ck[:], []byte(pqPrologue))
	return ss
}

func (ss *pqSymmetricState) zero() {
	if ss == nil {
		return
	}
	ss.ck.Zero()
	ss.h.Zero()
	ss.k.Zero()
	ss.hasKey = false
	ss.nonce = 0
}

func (ss *pqSymmetricState) mixHash(data []byte) {
	ss.h = sha512Hash32(ss.h[:], data)
}

func (ss *pqSymmetricState) mixHashUint32(v uint32) {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	ss.mixHash(b[:])
}

func (ss *pqSymmetricState) mixKey(ikm []byte) {
	ss.ck, ss.k = pqKDF2(ss.ck, ikm)
	ss.hasKey = true
	ss.nonce = 0
}

func (ss *pqSymmetricState) mixKeyAndHash(ikm []byte) {
	var tempH Key
	ss.ck, tempH, ss.k = pqKDF3(ss.ck, ikm)
	ss.mixHash(tempH[:])
	tempH.Zero()
	ss.hasKey = true
	ss.nonce = 0
}

func (ss *pqSymmetricState) encryptAndHash(plaintext []byte) ([]byte, error) {
	if !ss.hasKey {
		ss.mixHash(plaintext)
		return append([]byte(nil), plaintext...), nil
	}
	aead, err := chacha20poly1305.New(ss.k[:])
	if err != nil {
		return nil, err
	}
	nonce := makeNonce(ss.nonce)
	ss.nonce++
	ct := aead.Seal(nil, nonce[:], plaintext, ss.h[:])
	ss.mixHash(ct)
	return ct, nil
}

func (ss *pqSymmetricState) decryptAndHash(ciphertext []byte) ([]byte, error) {
	if !ss.hasKey {
		ss.mixHash(ciphertext)
		return append([]byte(nil), ciphertext...), nil
	}
	aead, err := chacha20poly1305.New(ss.k[:])
	if err != nil {
		return nil, err
	}
	nonce := makeNonce(ss.nonce)
	ss.nonce++
	pt, err := aead.Open(nil, nonce[:], ciphertext, ss.h[:])
	if err != nil {
		return nil, ErrDecryptFailed
	}
	ss.mixHash(ciphertext)
	return pt, nil
}

func (ss *pqSymmetricState) split2() (k1, k2 Key) {
	return pqKDF2(ss.ck, ss.h[:])
}

func (ss *pqSymmetricState) split3() (k1, k2, k3 Key) {
	return pqKDF3(ss.ck, ss.h[:])
}

// writeFileAtomic0600 safely writes data to path via a randomized 0600 temp file and atomic rename.
func writeFileAtomic0600(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".wg-mesh-tmp-*")
	if err != nil {
		return err
	}
	tmpName := f.Name()
	ok := false
	defer func() {
		if !ok {
			_ = f.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	ok = true
	return nil
}

// --- Local Persistent Classic McEliece Identity & 32B-Committed Peer Cache ---

// PQIdentity holds this node's long-term Classic McEliece static keypair, bound X25519 static keypair,
// and its 32-byte PQKeyID. Raw McEliece SK bytes are NOT retained in memory after load/save.
type PQIdentity struct {
	WGPriv  Key
	WGPub   Key
	PQKeyID Key
	SK      kem.PrivateKey
	PK      kem.PublicKey
	PKBytes []byte
}

// GeneratePQIdentity creates a fresh Classic McEliece-348864f static keypair bound to (wgPriv, wgPub).
func GeneratePQIdentity(wgPriv, wgPub Key) (*PQIdentity, error) {
	if wgPriv.IsZero() || wgPub.IsZero() {
		return nil, errors.New("non-zero wg keypair required for PQIdentity")
	}
	derivedPub, err := PublicKeyFromPrivate(wgPriv)
	if err != nil || subtle.ConstantTimeCompare(derivedPub[:], wgPub[:]) != 1 {
		return nil, errors.New("wgPriv does not match wgPub")
	}
	sch := mceliece348864f.Scheme()
	pk, sk, err := sch.GenerateKeyPair()
	if err != nil {
		return nil, fmt.Errorf("mceliece348864f keygen: %w", err)
	}
	pkBytes, err := pk.MarshalBinary()
	if err != nil {
		return nil, err
	}
	return &PQIdentity{
		WGPriv:  wgPriv,
		WGPub:   wgPub,
		PQKeyID: ComputePQKeyID(wgPub, pkBytes),
		SK:      sk,
		PK:      pk,
		PKBytes: pkClone(pkBytes),
	}, nil
}

// LoadOrGeneratePQIdentity loads a persisted Classic McEliece static keypair from path (if bound
// to the same wgPub) or generates and atomically persists a new one with mode 0600.
func LoadOrGeneratePQIdentity(path string, wgPriv, wgPub Key) (*PQIdentity, error) {
	if wgPriv.IsZero() || wgPub.IsZero() {
		return nil, errors.New("non-zero wg keypair required for PQIdentity")
	}
	derivedPub, err := PublicKeyFromPrivate(wgPriv)
	if err != nil || subtle.ConstantTimeCompare(derivedPub[:], wgPub[:]) != 1 {
		return nil, errors.New("wgPriv does not match wgPub")
	}
	if id, err := loadPQIdentity(path, wgPriv, wgPub); err == nil {
		return id, nil
	}
	id, err := GeneratePQIdentity(wgPriv, wgPub)
	if err != nil {
		return nil, err
	}
	if path != "" {
		if err := savePQIdentity(path, id); err != nil {
			return nil, err
		}
	}
	return id, nil
}

func loadPQIdentity(path string, wgPriv, wgPub Key) (*PQIdentity, error) {
	if path == "" {
		return nil, os.ErrNotExist
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	defer ZeroBytes(data)

	// Format: [8B magic][32B wgPub][4B skLen][sk][4B pkLen][pk]
	const headerLen = 8 + KeySize + 4
	if len(data) < headerLen || string(data[:8]) != pqIdentityFileMagic {
		return nil, errors.New("invalid pq identity file magic")
	}
	var fileWGPub Key
	copy(fileWGPub[:], data[8:8+KeySize])
	if fileWGPub != wgPub {
		return nil, errors.New("pq identity file bound to different wg pubkey")
	}
	off := 8 + KeySize
	skLen := int(binary.LittleEndian.Uint32(data[off : off+4]))
	off += 4
	if skLen != PQMcElieceSKSize || off+skLen+4 > len(data) {
		return nil, errors.New("invalid pq identity sk length")
	}
	skBytes := pkClone(data[off : off+skLen])
	defer ZeroBytes(skBytes)
	off += skLen
	pkLen := int(binary.LittleEndian.Uint32(data[off : off+4]))
	off += 4
	if pkLen != PQMcEliecePKSize || off+pkLen != len(data) {
		return nil, errors.New("invalid pq identity pk length")
	}
	pkBytes := pkClone(data[off : off+pkLen])

	sch := mceliece348864f.Scheme()
	sk, err := sch.UnmarshalBinaryPrivateKey(skBytes)
	if err != nil {
		return nil, fmt.Errorf("unmarshal mceliece sk: %w", err)
	}
	pk, err := sch.UnmarshalBinaryPublicKey(pkBytes)
	if err != nil {
		return nil, fmt.Errorf("unmarshal mceliece pk: %w", err)
	}
	return &PQIdentity{
		WGPriv:  wgPriv,
		WGPub:   wgPub,
		PQKeyID: ComputePQKeyID(wgPub, pkBytes),
		SK:      sk,
		PK:      pk,
		PKBytes: pkBytes,
	}, nil
}

func savePQIdentity(path string, id *PQIdentity) error {
	skBytes, err := id.SK.MarshalBinary()
	if err != nil {
		return fmt.Errorf("marshal mceliece sk: %w", err)
	}
	defer ZeroBytes(skBytes)

	buf := make([]byte, 0, 8+KeySize+4+len(skBytes)+4+len(id.PKBytes))
	defer ZeroBytes(buf)
	buf = append(buf, pqIdentityFileMagic...)
	buf = append(buf, id.WGPub[:]...)
	buf = binary.LittleEndian.AppendUint32(buf, uint32(len(skBytes)))
	buf = append(buf, skBytes...)
	buf = binary.LittleEndian.AppendUint32(buf, uint32(len(id.PKBytes)))
	buf = append(buf, id.PKBytes...)

	return writeFileAtomic0600(path, buf)
}

// CachedPQPeer holds a remote peer's verified Classic McEliece static public key indexed by its 32-byte PQKeyID.
type CachedPQPeer struct {
	PQKeyID Key
	WGPub   Key
	PK      kem.PublicKey
	PKBytes []byte
	SavedAt time.Time
}

// PQKeyStore manages persistent local caching and 32-byte fingerprint pinning of remote Classic McEliece public keys.
type PQKeyStore struct {
	mu            sync.RWMutex
	dir           string
	maxEntries    int
	byPQID        map[Key]*CachedPQPeer
	byWGPub       map[Key]*CachedPQPeer
	pinnedByWGPub map[Key]Key    // wgPub -> pinned 32B PQKeyID
	pinnedByIP    map[string]Key // mesh IP -> pinned 32B PQKeyID
}

// NewPQKeyStore initializes a PQKeyStore backed by dir (may be empty for in-memory only) and loads all valid cached PKs.
func NewPQKeyStore(dir string) (*PQKeyStore, error) {
	st := &PQKeyStore{
		dir:           dir,
		maxEntries:    DefaultMaxCachedPQPeers,
		byPQID:        make(map[Key]*CachedPQPeer),
		byWGPub:       make(map[Key]*CachedPQPeer),
		pinnedByWGPub: make(map[Key]Key),
		pinnedByIP:    make(map[string]Key),
	}
	if dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("mkdir pq pk cache %s: %w", dir, err)
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil, err
		}
		sch := mceliece348864f.Scheme()
		for _, ent := range entries {
			if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".pk") {
				continue
			}
			hexID := strings.TrimSuffix(ent.Name(), ".pk")
			expectedID, err := ParseKey(hexID)
			if err != nil {
				continue
			}
			fullPath := filepath.Join(dir, ent.Name())
			raw, err := os.ReadFile(fullPath)
			if err != nil || len(raw) != 8+KeySize+PQMcEliecePKSize || string(raw[:8]) != pqPubCacheFileMagic {
				continue
			}
			var wgPub Key
			copy(wgPub[:], raw[8:8+KeySize])
			pkBytes := pkClone(raw[8+KeySize:])
			actualID := ComputePQKeyID(wgPub, pkBytes)
			if subtle.ConstantTimeCompare(actualID[:], expectedID[:]) != 1 {
				continue
			}
			pk, err := sch.UnmarshalBinaryPublicKey(pkBytes)
			if err != nil {
				continue
			}
			info, _ := ent.Info()
			modTime := time.Now()
			if info != nil {
				modTime = info.ModTime()
			}
			rec := &CachedPQPeer{
				PQKeyID: expectedID,
				WGPub:   wgPub,
				PK:      pk,
				PKBytes: pkBytes,
				SavedAt: modTime,
			}
			st.byPQID[expectedID] = rec
			st.byWGPub[wgPub] = rec
		}
		// Enforce capacity cap on initial disk load by evicting oldest entries beyond maxEntries.
		for st.maxEntries > 0 && len(st.byPQID) > st.maxEntries {
			victim := st.findEvictableVictimLocked()
			if victim == nil {
				break
			}
			st.removePeerLocked(victim)
			_ = os.Remove(filepath.Join(st.dir, victim.PQKeyID.Hex()+".pk"))
		}
	}
	return st, nil
}

// SetMaxEntries overrides the maximum number of cached Classic McEliece public keys (for testing/tuning).
func (s *PQKeyStore) SetMaxEntries(max int) {
	if max <= 0 {
		return
	}
	s.mu.Lock()
	s.maxEntries = max
	s.mu.Unlock()
}

func (s *PQKeyStore) isPinnedLocked(rec *CachedPQPeer) bool {
	if rec == nil {
		return false
	}
	if pinned, ok := s.pinnedByWGPub[rec.WGPub]; ok && subtle.ConstantTimeCompare(pinned[:], rec.PQKeyID[:]) == 1 {
		return true
	}
	for _, pinned := range s.pinnedByIP {
		if subtle.ConstantTimeCompare(pinned[:], rec.PQKeyID[:]) == 1 {
			return true
		}
	}
	return false
}

func (s *PQKeyStore) findEvictableVictimLocked() *CachedPQPeer {
	var victim *CachedPQPeer
	for _, rec := range s.byPQID {
		if s.isPinnedLocked(rec) {
			continue
		}
		if victim == nil || rec.SavedAt.Before(victim.SavedAt) ||
			(rec.SavedAt.Equal(victim.SavedAt) && bytes.Compare(rec.PQKeyID[:], victim.PQKeyID[:]) < 0) {
			victim = rec
		}
	}
	return victim
}

func (s *PQKeyStore) removePeerLocked(rec *CachedPQPeer) {
	if rec == nil {
		return
	}
	delete(s.byPQID, rec.PQKeyID)
	if cur, ok := s.byWGPub[rec.WGPub]; ok && cur == rec {
		delete(s.byWGPub, rec.WGPub)
	}
}

// PinWGPub pins a 32-byte PQKeyID for a WireGuard static public key (e.g. from immutable registry).
func (s *PQKeyStore) PinWGPub(wgPub, pqKeyID Key) {
	if wgPub.IsZero() || pqKeyID.IsZero() {
		return
	}
	s.mu.Lock()
	s.pinnedByWGPub[wgPub] = pqKeyID
	s.mu.Unlock()
}

// PinIP pins a 32-byte PQKeyID for a mesh IP address (from user's 32-byte static config).
func (s *PQKeyStore) PinIP(ip string, pqKeyID Key) {
	ip = strings.TrimSpace(ip)
	if ip == "" || pqKeyID.IsZero() {
		return
	}
	s.mu.Lock()
	s.pinnedByIP[ip] = pqKeyID
	s.mu.Unlock()
}

// CheckIPPin verifies that a peer claiming ip has a non-zero PQKeyID matching any user-configured 32-byte pin.
func (s *PQKeyStore) CheckIPPin(ip string, pqKeyID Key) error {
	s.mu.RLock()
	pinned, ok := s.pinnedByIP[strings.TrimSpace(ip)]
	s.mu.RUnlock()
	if !ok {
		return nil
	}
	if pqKeyID.IsZero() || subtle.ConstantTimeCompare(pinned[:], pqKeyID[:]) != 1 {
		return fmt.Errorf("%w: ip=%s got=%s want=%s", ErrPQKeyPinMismatch, ip, pqKeyID.Short(), pinned.Short())
	}
	return nil
}

// Put verifies a received Classic McEliece public key against its committed 32-byte PQKeyID (and any pin),
// unpacks it, caches it in memory (enforcing maxEntries by evicting the oldest unpinned peer), and atomically writes it to disk.
func (s *PQKeyStore) Put(expectedPQID Key, wgPub Key, mcPKBytes []byte) (*CachedPQPeer, error) {
	if len(mcPKBytes) != PQMcEliecePKSize {
		return nil, fmt.Errorf("%w: invalid mceliece pk size %d", ErrPQKeyDigestInvalid, len(mcPKBytes))
	}
	actualID := ComputePQKeyID(wgPub, mcPKBytes)
	if subtle.ConstantTimeCompare(actualID[:], expectedPQID[:]) != 1 {
		return nil, fmt.Errorf("%w: got=%s want=%s", ErrPQKeyDigestInvalid, actualID.Short(), expectedPQID.Short())
	}

	s.mu.RLock()
	pinned, hasPin := s.pinnedByWGPub[wgPub]
	_, existsAlready := s.byPQID[expectedPQID]
	fullAndAllPinned := false
	if !existsAlready && s.maxEntries > 0 && len(s.byPQID) >= s.maxEntries {
		if oldWG, hasOldWG := s.byWGPub[wgPub]; !hasOldWG || oldWG.PQKeyID == expectedPQID {
			if s.findEvictableVictimLocked() == nil {
				fullAndAllPinned = true
			}
		}
	}
	s.mu.RUnlock()
	if hasPin && subtle.ConstantTimeCompare(pinned[:], expectedPQID[:]) != 1 {
		return nil, fmt.Errorf("%w: wgpub=%s got=%s want=%s", ErrPQKeyPinMismatch, wgPub.Short(), expectedPQID.Short(), pinned.Short())
	}
	if fullAndAllPinned {
		return nil, ErrPQKeyStoreFull
	}

	sch := mceliece348864f.Scheme()
	pkCopy := pkClone(mcPKBytes)
	pk, err := sch.UnmarshalBinaryPublicKey(pkCopy)
	if err != nil {
		return nil, fmt.Errorf("unmarshal remote mceliece pk: %w", err)
	}

	rec := &CachedPQPeer{
		PQKeyID: expectedPQID,
		WGPub:   wgPub,
		PK:      pk,
		PKBytes: pkCopy,
		SavedAt: time.Now(),
	}

	var dest string
	if s.dir != "" {
		buf := make([]byte, 0, 8+KeySize+PQMcEliecePKSize)
		buf = append(buf, pqPubCacheFileMagic...)
		buf = append(buf, wgPub[:]...)
		buf = append(buf, pkCopy...)
		dest = filepath.Join(s.dir, expectedPQID.Hex()+".pk")
		if err := writeFileAtomic0600(dest, buf); err != nil {
			return nil, fmt.Errorf("write pq pk cache: %w", err)
		}
	}

	var toRemoveFiles []string
	s.mu.Lock()
	// Re-check pin under write lock in case PinWGPub raced with Put.
	if pinned2, hasPin2 := s.pinnedByWGPub[wgPub]; hasPin2 && subtle.ConstantTimeCompare(pinned2[:], expectedPQID[:]) != 1 {
		s.mu.Unlock()
		if dest != "" {
			_ = os.Remove(dest)
		}
		return nil, fmt.Errorf("%w: wgpub=%s got=%s want=%s", ErrPQKeyPinMismatch, wgPub.Short(), expectedPQID.Short(), pinned2.Short())
	}
	// If wgPub previously held a different (unpinned) PQKeyID, clean up its superseded entry and disk file.
	if oldWG, hasOldWG := s.byWGPub[wgPub]; hasOldWG && oldWG.PQKeyID != expectedPQID {
		s.removePeerLocked(oldWG)
		if s.dir != "" {
			toRemoveFiles = append(toRemoveFiles, filepath.Join(s.dir, oldWG.PQKeyID.Hex()+".pk"))
		}
	}
	if _, exists := s.byPQID[expectedPQID]; !exists && s.maxEntries > 0 {
		for len(s.byPQID) >= s.maxEntries {
			victim := s.findEvictableVictimLocked()
			if victim == nil {
				s.mu.Unlock()
				if dest != "" {
					_ = os.Remove(dest)
				}
				return nil, ErrPQKeyStoreFull
			}
			s.removePeerLocked(victim)
			if s.dir != "" {
				toRemoveFiles = append(toRemoveFiles, filepath.Join(s.dir, victim.PQKeyID.Hex()+".pk"))
			}
		}
	}
	s.byPQID[expectedPQID] = rec
	s.byWGPub[wgPub] = rec
	s.mu.Unlock()

	for _, f := range toRemoveFiles {
		_ = os.Remove(f)
	}
	return rec, nil
}

func (s *PQKeyStore) GetByPQID(id Key) (*CachedPQPeer, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.byPQID[id]
	return r, ok
}

func (s *PQKeyStore) GetByWGPub(wgPub Key) (*CachedPQPeer, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.byWGPub[wgPub]
	return r, ok
}

func (s *PQKeyStore) HasPQID(id Key) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.byPQID[id]
	return ok
}

func (s *PQKeyStore) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.byPQID)
}

func pkClone(b []byte) []byte {
	out := make([]byte, len(b))
	copy(out, b)
	return out
}

// ============================================================================================
// Phase 0: 1-RTT PSK + Ephemeral sntrup761 + Hybrid Static X25519 Bootstrap Handshake (0x05 & 0x06)
// Used ONLY when one side does not yet have the other's 261 KB Classic McEliece PK cached.
// Both peers cryptographically prove ownership of their static X25519 WGPriv via esX, seX, ssX,
// preventing a PSK holder from impersonating another node's WGPub during Phase 0 PK sync!
// ============================================================================================

type PQBootstrapState struct {
	mu          sync.Mutex
	ss          *pqSymmetricState
	localID     *PQIdentity
	netKeys     DerivedNetworkKeys
	localIndex  uint32
	ephSNTRUPSK *sntrup761.PrivateKey
	ephX25519SK Key
	completed   bool
	createdAt   time.Time
}

// Zero marks the bootstrap handshake state finished and wipes ephemeral private keys and symmetric chaining state.
func (bs *PQBootstrapState) Zero() {
	if bs == nil {
		return
	}
	bs.mu.Lock()
	bs.completed = true
	bs.zeroLocked()
	bs.mu.Unlock()
}

func (bs *PQBootstrapState) zeroLocked() {
	if bs == nil {
		return
	}
	bs.ephX25519SK.Zero()
	if bs.ephSNTRUPSK != nil {
		ZeroBytes(bs.ephSNTRUPSK[:])
	}
	if bs.ss != nil {
		bs.ss.zero()
	}
}

// NewPQBootstrapInitiator starts a 1-RTT Phase 0 PSK+Ephemeral-PQ+Static-X25519 handshake (1303 bytes, single MTU).
func NewPQBootstrapInitiator(localID *PQIdentity, netKeys DerivedNetworkKeys, localIndex uint32) (*PQBootstrapState, []byte, error) {
	if localID == nil || localID.WGPriv.IsZero() {
		return nil, nil, errors.New("invalid local PQIdentity")
	}
	epkPQ, eskPQ, err := sntrup761.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("sntrup761 keygen: %w", err)
	}
	ephXSK, ephXPK, err := GenerateKeyPair()
	if err != nil {
		ZeroBytes(eskPQ[:])
		return nil, nil, err
	}

	ss := newPQSymmetricState(pqBootstrapProtocolName)
	ss.mixKeyAndHash(netKeys.NoisePSK[:])
	ss.mixHashUint32(localIndex)
	ss.mixHash(epkPQ[:])
	ss.mixHash(ephXPK[:])
	ss.mixKey(ephXPK[:])

	ts := NextTAI64N()
	plain := make([]byte, 0, KeySize+KeySize+TAI64NSize)
	plain = append(plain, localID.PQKeyID[:]...)
	plain = append(plain, localID.WGPub[:]...)
	plain = append(plain, ts[:]...)
	encID, err := ss.encryptAndHash(plain)
	if err != nil {
		ephXSK.Zero()
		ZeroBytes(eskPQ[:])
		ss.zero()
		return nil, nil, err
	}

	pkt := make([]byte, 0, PQBootstrapInitSize)
	pkt = append(pkt, PacketPQBootstrapInit)
	pkt = binary.LittleEndian.AppendUint32(pkt, localIndex)
	pkt = append(pkt, epkPQ[:]...)
	pkt = append(pkt, ephXPK[:]...)
	pkt = append(pkt, encID...)
	pkt = appendPQMAC1(netKeys.MAC1Key, pkt)

	return &PQBootstrapState{
		ss:          ss,
		localID:     localID,
		netKeys:     netKeys,
		localIndex:  localIndex,
		ephSNTRUPSK: eskPQ,
		ephX25519SK: ephXSK,
		createdAt:   time.Now(),
	}, pkt, nil
}

// ConsumePQBootstrapInit validates Msg1 (0x05) and finishes Responder side in 1 RTT, returning
// Msg2 (0x06, 1188 bytes), a BootstrapOnly TransportSession strictly for upper-layer PK sync,
// and the verified initiator TAI64N timestamp.
func ConsumePQBootstrapInit(localID *PQIdentity, netKeys DerivedNetworkKeys, localIndex uint32, msg1 []byte) ([]byte, *TransportSession, [TAI64NSize]byte, error) {
	var initTS [TAI64NSize]byte
	if localID == nil || localID.WGPriv.IsZero() {
		return nil, nil, initTS, errors.New("invalid local PQIdentity")
	}
	if len(msg1) != PQBootstrapInitSize || msg1[0] != PacketPQBootstrapInit {
		return nil, nil, initTS, ErrInvalidPacket
	}
	if !VerifyPQMAC1(netKeys.MAC1Key, msg1) {
		return nil, nil, initTS, ErrMAC1Failed
	}

	remoteIndex := binary.LittleEndian.Uint32(msg1[1:5])
	off := 5
	var remoteEPKPQ sntrup761.PublicKey
	copy(remoteEPKPQ[:], msg1[off:off+PQSNTRUPPKSize])
	off += PQSNTRUPPKSize
	var remoteEPKX Key
	copy(remoteEPKX[:], msg1[off:off+KeySize])
	off += KeySize
	encID := msg1[off : len(msg1)-MAC1Size]

	ss := newPQSymmetricState(pqBootstrapProtocolName)
	defer ss.zero()
	ss.mixKeyAndHash(netKeys.NoisePSK[:])
	ss.mixHashUint32(remoteIndex)
	ss.mixHash(remoteEPKPQ[:])
	ss.mixHash(remoteEPKX[:])
	ss.mixKey(remoteEPKX[:])

	plain, err := ss.decryptAndHash(encID)
	if err != nil {
		return nil, nil, initTS, err
	}
	if len(plain) != KeySize+KeySize+TAI64NSize {
		return nil, nil, initTS, ErrInvalidPacket
	}
	var remotePQID, remoteWGPub Key
	copy(remotePQID[:], plain[0:KeySize])
	copy(remoteWGPub[:], plain[KeySize:2*KeySize])
	copy(initTS[:], plain[2*KeySize:])
	if err := ValidateTimestamp(initTS, time.Now()); err != nil {
		return nil, nil, initTS, err
	}

	// Encapsulate to initiator's ephemeral sntrup761 PK + ephemeral & static X25519 DH
	ectPQ, ssPQ, err := sntrup761.Encapsulate(rand.Reader, &remoteEPKPQ)
	if err != nil {
		return nil, nil, initTS, fmt.Errorf("sntrup761 encap: %w", err)
	}
	defer ZeroBytes(ssPQ[:])

	ephXSK, ephXPK, err := GenerateKeyPair()
	if err != nil {
		return nil, nil, initTS, err
	}
	defer ephXSK.Zero()

	eeX, err := DH(ephXSK, remoteEPKX)
	if err != nil {
		return nil, nil, initTS, err
	}
	defer eeX.Zero()

	// Initiator static proof: initiator MUST possess remoteWGPriv to compute DH(remoteWGPriv, ephXPK)
	// and decrypt encResp!
	esX, err := DH(ephXSK, remoteWGPub)
	if err != nil {
		return nil, nil, initTS, err
	}
	defer esX.Zero()

	// Responder static proof + mutual static DH mixed after encrypting respPlain (when initiator learns localID.WGPub)
	seX, err := DH(localID.WGPriv, remoteEPKX)
	if err != nil {
		return nil, nil, initTS, err
	}
	defer seX.Zero()

	ssX, err := DH(localID.WGPriv, remoteWGPub)
	if err != nil {
		return nil, nil, initTS, err
	}
	defer ssX.Zero()

	ss.mixHashUint32(localIndex)
	ss.mixHashUint32(remoteIndex)
	ss.mixHash(ectPQ[:])
	ss.mixKey(ssPQ[:])
	ss.mixHash(ephXPK[:])
	ss.mixKey(eeX[:])
	ss.mixKey(esX[:])

	respTS := NextTAI64N()
	respPlain := make([]byte, 0, KeySize+KeySize+TAI64NSize)
	respPlain = append(respPlain, localID.PQKeyID[:]...)
	respPlain = append(respPlain, localID.WGPub[:]...)
	respPlain = append(respPlain, respTS[:]...)
	encResp, err := ss.encryptAndHash(respPlain)
	if err != nil {
		return nil, nil, initTS, err
	}

	ss.mixKey(seX[:])
	ss.mixKey(ssX[:])

	pkt := make([]byte, 0, PQBootstrapRespSize)
	pkt = append(pkt, PacketPQBootstrapResp)
	pkt = binary.LittleEndian.AppendUint32(pkt, localIndex)
	pkt = binary.LittleEndian.AppendUint32(pkt, remoteIndex)
	pkt = append(pkt, ectPQ[:]...)
	pkt = append(pkt, ephXPK[:]...)
	pkt = append(pkt, encResp...)
	pkt = appendPQMAC1(netKeys.MAC1Key, pkt)

	kRecv, kSend := ss.split2()
	defer kRecv.Zero()
	defer kSend.Zero()
	sess, err := newTransportSession(localIndex, remoteIndex, remoteWGPub, kSend, kRecv)
	if err != nil {
		return nil, nil, initTS, err
	}
	sess.RemotePQKeyID = remotePQID
	sess.IsBootstrap = true
	return pkt, sess, initTS, nil
}

// ConsumePQBootstrapResp completes Initiator side of Phase 0 in 1 RTT, returning a BootstrapOnly
// TransportSession and the verified responder TAI64N timestamp.
// All decryption and validation runs on a stack copy of ss so a forged/invalid response never corrupts pending state.
func (bs *PQBootstrapState) ConsumePQBootstrapResp(msg2 []byte) (*TransportSession, [TAI64NSize]byte, error) {
	var respTS [TAI64NSize]byte
	if len(msg2) != PQBootstrapRespSize || msg2[0] != PacketPQBootstrapResp {
		return nil, respTS, ErrInvalidPacket
	}
	if !VerifyPQMAC1(bs.netKeys.MAC1Key, msg2) {
		return nil, respTS, ErrMAC1Failed
	}

	remoteIndex := binary.LittleEndian.Uint32(msg2[1:5])
	recvIndex := binary.LittleEndian.Uint32(msg2[5:9])
	if recvIndex != bs.localIndex {
		return nil, respTS, ErrInvalidPacket
	}

	bs.mu.Lock()
	defer bs.mu.Unlock()
	if bs.completed {
		return nil, respTS, ErrHandshakeComplete
	}

	off := 9
	var ectPQ sntrup761.Ciphertext
	copy(ectPQ[:], msg2[off:off+PQSNTRUPCTSize])
	off += PQSNTRUPCTSize
	var remoteEPKX Key
	copy(remoteEPKX[:], msg2[off:off+KeySize])
	off += KeySize
	encResp := msg2[off : len(msg2)-MAC1Size]

	ssPQ := sntrup761.Decapsulate(&ectPQ, bs.ephSNTRUPSK)
	defer ZeroBytes(ssPQ[:])

	eeX, err := DH(bs.ephX25519SK, remoteEPKX)
	if err != nil {
		return nil, respTS, err
	}
	defer eeX.Zero()

	esX, err := DH(bs.localID.WGPriv, remoteEPKX)
	if err != nil {
		return nil, respTS, err
	}
	defer esX.Zero()

	ssCopy := *bs.ss
	defer ssCopy.zero()

	ssCopy.mixHashUint32(remoteIndex)
	ssCopy.mixHashUint32(bs.localIndex)
	ssCopy.mixHash(ectPQ[:])
	ssCopy.mixKey(ssPQ[:])
	ssCopy.mixHash(remoteEPKX[:])
	ssCopy.mixKey(eeX[:])
	ssCopy.mixKey(esX[:])

	plain, err := ssCopy.decryptAndHash(encResp)
	if err != nil {
		return nil, respTS, err
	}
	if len(plain) != KeySize+KeySize+TAI64NSize {
		return nil, respTS, ErrInvalidPacket
	}
	var remotePQID, remoteWGPub Key
	copy(remotePQID[:], plain[0:KeySize])
	copy(remoteWGPub[:], plain[KeySize:2*KeySize])
	copy(respTS[:], plain[2*KeySize:])
	if err := ValidateTimestamp(respTS, time.Now()); err != nil {
		return nil, respTS, err
	}

	seX, err := DH(bs.ephX25519SK, remoteWGPub)
	if err != nil {
		return nil, respTS, err
	}
	defer seX.Zero()

	ssX, err := DH(bs.localID.WGPriv, remoteWGPub)
	if err != nil {
		return nil, respTS, err
	}
	defer ssX.Zero()

	ssCopy.mixKey(seX[:])
	ssCopy.mixKey(ssX[:])

	kSend, kRecv := ssCopy.split2()
	defer kSend.Zero()
	defer kRecv.Zero()

	sess, err := newTransportSession(bs.localIndex, remoteIndex, remoteWGPub, kSend, kRecv)
	if err != nil {
		return nil, respTS, err
	}
	sess.RemotePQKeyID = remotePQID
	sess.IsBootstrap = true

	bs.completed = true
	bs.zeroLocked()
	return sess, respTS, nil
}

// ============================================================================================
// Phase 1: 1-RTT Single-MTU Full Post-Quantum + Hybrid Static X25519 Handshake (0x07 & 0x08)
// sntrup761 (ephemeral FS) + Classic McEliece-348864f (mutual static PQ auth) +
// X25519 (ephemeral FS + mutual static esX/seX/ssX proof of WGPriv) + SHA-512
// Msg 1 = 1367 B | Msg 2 = 1220 B (both fit in 1 RTT and a single MTU, even over Relay!)
// ============================================================================================

type PQHandshakeState struct {
	mu          sync.Mutex
	ss          *pqSymmetricState
	localID     *PQIdentity
	remotePeer  *CachedPQPeer
	netKeys     DerivedNetworkKeys
	localIndex  uint32
	ephSNTRUPSK *sntrup761.PrivateKey
	ephX25519SK Key
	completed   bool
	createdAt   time.Time
}

// Zero marks the Phase 1 handshake state finished and wipes ephemeral private keys and symmetric chaining state.
func (hs *PQHandshakeState) Zero() {
	if hs == nil {
		return
	}
	hs.mu.Lock()
	hs.completed = true
	hs.zeroLocked()
	hs.mu.Unlock()
}

func (hs *PQHandshakeState) zeroLocked() {
	if hs == nil {
		return
	}
	hs.ephX25519SK.Zero()
	if hs.ephSNTRUPSK != nil {
		ZeroBytes(hs.ephSNTRUPSK[:])
	}
	if hs.ss != nil {
		hs.ss.zero()
	}
}

// RemotePQKeyID returns the responder's 32-byte PQKeyID targeted by this in-flight handshake.
func (hs *PQHandshakeState) RemotePQKeyID() Key {
	if hs == nil || hs.remotePeer == nil {
		return Key{}
	}
	return hs.remotePeer.PQKeyID
}

// NewPQInitiatorHandshake builds the 1-RTT single-MTU PacketPQInit (0x07, 1367 bytes)
// using the responder's locally cached Classic McEliece public key and X25519 static WGPub.
func NewPQInitiatorHandshake(localID *PQIdentity, remote *CachedPQPeer, netKeys DerivedNetworkKeys, localIndex uint32) (*PQHandshakeState, []byte, error) {
	return NewPQInitiatorHandshakeAt(localID, remote, netKeys, localIndex, NextTAI64N())
}

// NewPQInitiatorHandshakeAt builds PacketPQInit (0x07) with an explicit TAI64N timestamp.
func NewPQInitiatorHandshakeAt(localID *PQIdentity, remote *CachedPQPeer, netKeys DerivedNetworkKeys, localIndex uint32, ts [TAI64NSize]byte) (*PQHandshakeState, []byte, error) {
	if localID == nil || localID.WGPriv.IsZero() || remote == nil || remote.PK == nil || remote.WGPub.IsZero() {
		return nil, nil, ErrUnknownRemotePQKey
	}
	epkPQ, eskPQ, err := sntrup761.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("sntrup761 keygen: %w", err)
	}
	ephXSK, ephXPK, err := GenerateKeyPair()
	if err != nil {
		ZeroBytes(eskPQ[:])
		return nil, nil, err
	}
	mcCTR, ssMCR, err := mceliece348864f.Scheme().Encapsulate(remote.PK)
	if err != nil {
		ephXSK.Zero()
		ZeroBytes(eskPQ[:])
		return nil, nil, fmt.Errorf("mceliece encap to responder: %w", err)
	}
	defer ZeroBytes(ssMCR)

	// Hybrid static X25519 DH to Responder's WGPub (proves Responder holds both McEliece SK and WGPriv!)
	esX, err := DH(ephXSK, remote.WGPub)
	if err != nil {
		ephXSK.Zero()
		ZeroBytes(eskPQ[:])
		return nil, nil, err
	}
	defer esX.Zero()

	ss := newPQSymmetricState(pqFullProtocolName)
	ss.mixKeyAndHash(netKeys.NoisePSK[:])
	ss.mixHashUint32(localIndex)
	ss.mixHash(remote.PQKeyID[:]) // Pre-message commitment to Responder's 32B static PQKeyID
	ss.mixHash(remote.WGPub[:])   // Pre-message commitment to Responder's 32B static X25519 WGPub
	ss.mixHash(epkPQ[:])
	ss.mixHash(ephXPK[:])
	ss.mixHash(mcCTR)
	ss.mixKey(ssMCR)
	ss.mixKey(esX[:])

	plain := make([]byte, 0, KeySize+TAI64NSize)
	plain = append(plain, localID.PQKeyID[:]...)
	plain = append(plain, ts[:]...)
	encInit, err := ss.encryptAndHash(plain)
	if err != nil {
		ephXSK.Zero()
		ZeroBytes(eskPQ[:])
		ss.zero()
		return nil, nil, err
	}

	pkt := make([]byte, 0, PQInitSize)
	pkt = append(pkt, PacketPQInit)
	pkt = binary.LittleEndian.AppendUint32(pkt, localIndex)
	pkt = append(pkt, epkPQ[:]...)
	pkt = append(pkt, ephXPK[:]...)
	pkt = append(pkt, mcCTR...)
	pkt = append(pkt, encInit...)
	pkt = appendPQMAC1(netKeys.MAC1Key, pkt)

	return &PQHandshakeState{
		ss:          ss,
		localID:     localID,
		remotePeer:  remote,
		netKeys:     netKeys,
		localIndex:  localIndex,
		ephSNTRUPSK: eskPQ,
		ephX25519SK: ephXSK,
		createdAt:   time.Now(),
	}, pkt, nil
}

// ConsumePQInitAndCreateResp processes PacketPQInit (0x07, 1367 B) and produces PacketPQResp (0x08, 1220 B)
// plus the ready-to-use 1-RTT TransportSession (with per-peer PQ WGPairPSK) and verified initiator TAI64N.
// If Responder authenticated the packet with its own McEliece SK + WGPriv but does not yet have the Initiator's
// Classic McEliece PK cached locally, it returns (nil, nil, initPQID, initTS, ErrUnknownRemotePQKey).
func ConsumePQInitAndCreateResp(localID *PQIdentity, store *PQKeyStore, netKeys DerivedNetworkKeys, localIndex uint32, msg1 []byte) ([]byte, *TransportSession, Key, [TAI64NSize]byte, error) {
	var initPQID Key
	var initTS [TAI64NSize]byte
	if localID == nil || localID.WGPriv.IsZero() {
		return nil, nil, initPQID, initTS, errors.New("invalid local PQIdentity")
	}
	if len(msg1) != PQInitSize || msg1[0] != PacketPQInit {
		return nil, nil, initPQID, initTS, ErrInvalidPacket
	}
	if !VerifyPQMAC1(netKeys.MAC1Key, msg1) {
		return nil, nil, initPQID, initTS, ErrMAC1Failed
	}

	remoteIndex := binary.LittleEndian.Uint32(msg1[1:5])
	off := 5
	var remoteEPKPQ sntrup761.PublicKey
	copy(remoteEPKPQ[:], msg1[off:off+PQSNTRUPPKSize])
	off += PQSNTRUPPKSize
	var remoteEPKX Key
	copy(remoteEPKX[:], msg1[off:off+KeySize])
	off += KeySize
	mcCTR := msg1[off : off+PQMcElieceCTSize]
	off += PQMcElieceCTSize
	encInit := msg1[off : len(msg1)-MAC1Size]

	ssMCR, err := mceliece348864f.Scheme().Decapsulate(localID.SK, mcCTR)
	if err != nil {
		return nil, nil, initPQID, initTS, ErrDecryptFailed
	}
	defer ZeroBytes(ssMCR)

	esX, err := DH(localID.WGPriv, remoteEPKX)
	if err != nil {
		return nil, nil, initPQID, initTS, err
	}
	defer esX.Zero()

	ss := newPQSymmetricState(pqFullProtocolName)
	defer ss.zero()
	ss.mixKeyAndHash(netKeys.NoisePSK[:])
	ss.mixHashUint32(remoteIndex)
	ss.mixHash(localID.PQKeyID[:])
	ss.mixHash(localID.WGPub[:])
	ss.mixHash(remoteEPKPQ[:])
	ss.mixHash(remoteEPKX[:])
	ss.mixHash(mcCTR)
	ss.mixKey(ssMCR)
	ss.mixKey(esX[:])

	plain, err := ss.decryptAndHash(encInit)
	if err != nil {
		return nil, nil, initPQID, initTS, err
	}
	if len(plain) != KeySize+TAI64NSize {
		return nil, nil, initPQID, initTS, ErrInvalidPacket
	}
	copy(initPQID[:], plain[0:KeySize])
	copy(initTS[:], plain[KeySize:])
	if err := ValidateTimestamp(initTS, time.Now()); err != nil {
		return nil, nil, initPQID, initTS, err
	}

	// Look up Initiator's verified Classic McEliece PK from local 32B-indexed cache
	remotePeer, ok := store.GetByPQID(initPQID)
	if !ok {
		return nil, nil, initPQID, initTS, ErrUnknownRemotePQKey
	}

	// Responder ephemeral sntrup761 + X25519 + static McEliece encapsulation + static X25519 DH to Initiator
	ectPQ, ssPQ, err := sntrup761.Encapsulate(rand.Reader, &remoteEPKPQ)
	if err != nil {
		return nil, nil, initPQID, initTS, fmt.Errorf("sntrup761 encap: %w", err)
	}
	defer ZeroBytes(ssPQ[:])

	ephXSK, ephXPK, err := GenerateKeyPair()
	if err != nil {
		return nil, nil, initPQID, initTS, err
	}
	defer ephXSK.Zero()

	eeX, err := DH(ephXSK, remoteEPKX)
	if err != nil {
		return nil, nil, initPQID, initTS, err
	}
	defer eeX.Zero()

	ssX, err := DH(localID.WGPriv, remotePeer.WGPub)
	if err != nil {
		return nil, nil, initPQID, initTS, err
	}
	defer ssX.Zero()

	seX, err := DH(ephXSK, remotePeer.WGPub)
	if err != nil {
		return nil, nil, initPQID, initTS, err
	}
	defer seX.Zero()

	mcCTI, ssMCI, err := mceliece348864f.Scheme().Encapsulate(remotePeer.PK)
	if err != nil {
		return nil, nil, initPQID, initTS, fmt.Errorf("mceliece encap to initiator: %w", err)
	}
	defer ZeroBytes(ssMCI)

	ss.mixHashUint32(localIndex)
	ss.mixHashUint32(remoteIndex)
	ss.mixHash(ectPQ[:])
	ss.mixKey(ssPQ[:])
	ss.mixHash(ephXPK[:])
	ss.mixKey(eeX[:])
	ss.mixKey(ssX[:])

	respTS := NextTAI64N()
	respPlain := make([]byte, 0, PQMcElieceCTSize+TAI64NSize)
	respPlain = append(respPlain, mcCTI...)
	respPlain = append(respPlain, respTS[:]...)
	encResp, err := ss.encryptAndHash(respPlain)
	if err != nil {
		return nil, nil, initPQID, initTS, err
	}

	// Mix initiator-static McEliece shared secret + ephemeral-static X25519 DH AFTER encrypting mcCTI
	// so Initiator MUST possess BOTH its Classic McEliece SK AND its X25519 WGPriv to derive valid keys!
	ss.mixKeyAndHash(ssMCI)
	ss.mixKey(seX[:])

	pkt := make([]byte, 0, PQRespSize)
	pkt = append(pkt, PacketPQResp)
	pkt = binary.LittleEndian.AppendUint32(pkt, localIndex)
	pkt = binary.LittleEndian.AppendUint32(pkt, remoteIndex)
	pkt = append(pkt, ectPQ[:]...)
	pkt = append(pkt, ephXPK[:]...)
	pkt = append(pkt, encResp...)
	pkt = appendPQMAC1(netKeys.MAC1Key, pkt)

	kRecv, kSend, wgPairPSK := ss.split3()
	defer kRecv.Zero()
	defer kSend.Zero()
	sess, err := newTransportSession(localIndex, remoteIndex, remotePeer.WGPub, kSend, kRecv)
	if err != nil {
		wgPairPSK.Zero()
		return nil, nil, initPQID, initTS, err
	}
	sess.RemotePQKeyID = remotePeer.PQKeyID
	sess.WGPairPSK = wgPairPSK
	sess.IsPQFull = true
	return pkt, sess, initPQID, initTS, nil
}

// ConsumePQResp finishes Initiator side of the 1-RTT single-MTU handshake upon receiving PacketPQResp (0x08).
// All decryption and validation runs on a stack copy of ss so a forged/invalid response never corrupts pending state.
func (hs *PQHandshakeState) ConsumePQResp(msg2 []byte) (*TransportSession, [TAI64NSize]byte, error) {
	var respTS [TAI64NSize]byte
	if len(msg2) != PQRespSize || msg2[0] != PacketPQResp {
		return nil, respTS, ErrInvalidPacket
	}
	if !VerifyPQMAC1(hs.netKeys.MAC1Key, msg2) {
		return nil, respTS, ErrMAC1Failed
	}

	remoteIndex := binary.LittleEndian.Uint32(msg2[1:5])
	recvIndex := binary.LittleEndian.Uint32(msg2[5:9])
	if recvIndex != hs.localIndex {
		return nil, respTS, ErrInvalidPacket
	}

	hs.mu.Lock()
	defer hs.mu.Unlock()
	if hs.completed {
		return nil, respTS, ErrHandshakeComplete
	}

	off := 9
	var ectPQ sntrup761.Ciphertext
	copy(ectPQ[:], msg2[off:off+PQSNTRUPCTSize])
	off += PQSNTRUPCTSize
	var remoteEPKX Key
	copy(remoteEPKX[:], msg2[off:off+KeySize])
	off += KeySize
	encResp := msg2[off : len(msg2)-MAC1Size]

	ssPQ := sntrup761.Decapsulate(&ectPQ, hs.ephSNTRUPSK)
	defer ZeroBytes(ssPQ[:])

	eeX, err := DH(hs.ephX25519SK, remoteEPKX)
	if err != nil {
		return nil, respTS, err
	}
	defer eeX.Zero()

	ssX, err := DH(hs.localID.WGPriv, hs.remotePeer.WGPub)
	if err != nil {
		return nil, respTS, err
	}
	defer ssX.Zero()

	seX, err := DH(hs.localID.WGPriv, remoteEPKX)
	if err != nil {
		return nil, respTS, err
	}
	defer seX.Zero()

	ssCopy := *hs.ss
	defer ssCopy.zero()

	ssCopy.mixHashUint32(remoteIndex)
	ssCopy.mixHashUint32(hs.localIndex)
	ssCopy.mixHash(ectPQ[:])
	ssCopy.mixKey(ssPQ[:])
	ssCopy.mixHash(remoteEPKX[:])
	ssCopy.mixKey(eeX[:])
	ssCopy.mixKey(ssX[:])

	plain, err := ssCopy.decryptAndHash(encResp)
	if err != nil {
		return nil, respTS, err
	}
	if len(plain) != PQMcElieceCTSize+TAI64NSize {
		return nil, respTS, ErrInvalidPacket
	}
	mcCTI := plain[0:PQMcElieceCTSize]
	copy(respTS[:], plain[PQMcElieceCTSize:])
	if err := ValidateTimestamp(respTS, time.Now()); err != nil {
		return nil, respTS, err
	}

	ssMCI, err := mceliece348864f.Scheme().Decapsulate(hs.localID.SK, mcCTI)
	if err != nil {
		return nil, respTS, ErrDecryptFailed
	}
	defer ZeroBytes(ssMCI)

	ssCopy.mixKeyAndHash(ssMCI)
	ssCopy.mixKey(seX[:])

	kSend, kRecv, wgPairPSK := ssCopy.split3()
	defer kSend.Zero()
	defer kRecv.Zero()

	sess, err := newTransportSession(hs.localIndex, remoteIndex, hs.remotePeer.WGPub, kSend, kRecv)
	if err != nil {
		wgPairPSK.Zero()
		return nil, respTS, err
	}
	sess.RemotePQKeyID = hs.remotePeer.PQKeyID
	sess.WGPairPSK = wgPairPSK
	sess.IsPQFull = true

	hs.completed = true
	hs.zeroLocked()
	return sess, respTS, nil
}

// BuildPQNeedBootstrap builds a 53-byte authenticated hint telling Initiator that Responder
// does not yet have Initiator's Classic McEliece PK cached locally and needs Phase 0 sync.
func BuildPQNeedBootstrap(initiatorIdx uint32, responderPQID Key, mac1Key Key) []byte {
	pkt := make([]byte, 0, PQNeedBootstrapSize)
	pkt = append(pkt, PacketPQNeedBootstrap)
	pkt = binary.LittleEndian.AppendUint32(pkt, initiatorIdx)
	pkt = append(pkt, responderPQID[:]...)
	return appendPQMAC1(mac1Key, pkt)
}

// ParsePQNeedBootstrap verifies MAC1 and extracts (initiatorIdx, responderPQID) from PacketPQNeedBootstrap.
func ParsePQNeedBootstrap(pkt []byte, mac1Key Key) (uint32, Key, error) {
	var responderID Key
	if len(pkt) != PQNeedBootstrapSize || pkt[0] != PacketPQNeedBootstrap {
		return 0, responderID, ErrInvalidPacket
	}
	if !VerifyPQMAC1(mac1Key, pkt) {
		return 0, responderID, ErrMAC1Failed
	}
	initIdx := binary.LittleEndian.Uint32(pkt[1:5])
	copy(responderID[:], pkt[5:5+KeySize])
	return initIdx, responderID, nil
}

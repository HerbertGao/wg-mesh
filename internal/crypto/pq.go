package crypto

import (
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
	// Post-Quantum wire packet types (disjoint from 'd'=0x64 DHT and legacy 0x01..0x03).
	PacketPQBootstrapInit byte = 0x05 // Phase 0: 1-RTT PSK + ephemeral sntrup761 + X25519 Init (1303 B)
	PacketPQBootstrapResp byte = 0x06 // Phase 0: 1-RTT PSK + ephemeral sntrup761 + X25519 Resp (1188 B)
	PacketPQInit          byte = 0x07 // Phase 1: 1-RTT Single-MTU Full PQ Init (1367 B)
	PacketPQResp          byte = 0x08 // Phase 1: 1-RTT Single-MTU Full PQ Resp (1220 B)
	PacketPQNeedBootstrap byte = 0x09 // Stateless hint: responder lacks initiator's cached McEliece PK (53 B)

	// Single-layer WireGuard data-plane mux/relay packets (zero double encryption! Inner WG already carries
	// ChaCha20-Poly1305 + 120s-rotated post-quantum WGPairPSK).
	PacketRawDirectWG byte = 0x0A // [1B 0x0A][raw WireGuard UDP packet] (+1B overhead, 0 extra crypto)
	PacketRawRelayFwd byte = 0x0B // [1B 0x0B][4B destShortID LE][raw WireGuard UDP packet] (+5B, 0 relay crypto)
	PacketRawRelayDlv byte = 0x0C // [1B 0x0C][4B srcShortID LE][raw WireGuard UDP packet] (+5B, 0 relay crypto)

	PQSuiteName = "sntrup761+mceliece348864f+x25519+chacha20poly1305+sha512"

	PQMcEliecePKSize = mceliece348864f.PublicKeySize  // 261120 B
	PQMcElieceSKSize = mceliece348864f.PrivateKeySize // 6492 B
	PQMcElieceCTSize = mceliece348864f.CiphertextSize // 96 B
	PQSNTRUPPKSize   = sntrup761.PublicKeySize        // 1158 B
	PQSNTRUPCTSize   = sntrup761.CiphertextSize       // 1039 B

	// Exact single-MTU wire packet sizes (all fit in 1 RTT and a single 1500/1492 MTU, even when relayed!).
	PQBootstrapInitSize = 1 + 4 + PQSNTRUPPKSize + KeySize + (KeySize + KeySize + TAI64NSize + AEADTagSize) + MAC1Size             // 1303 B
	PQBootstrapRespSize = 1 + 4 + 4 + PQSNTRUPCTSize + KeySize + (KeySize + KeySize + TAI64NSize + AEADTagSize) + MAC1Size         // 1188 B
	PQInitSize          = 1 + 4 + PQSNTRUPPKSize + KeySize + PQMcElieceCTSize + (KeySize + TAI64NSize + AEADTagSize) + MAC1Size    // 1367 B
	PQRespSize          = 1 + 4 + 4 + PQSNTRUPCTSize + KeySize + (PQMcElieceCTSize + TAI64NSize + AEADTagSize) + MAC1Size          // 1220 B
	PQNeedBootstrapSize = 1 + 4 + KeySize + MAC1Size                                                                                // 53 B

	pqBootstrapProtocolName = "PQWG_Bootstrap_sntrup761_25519_ChaChaPoly_SHA512"
	pqFullProtocolName      = "PQWG_IKpsk2_sntrup761_mceliece348864f_25519_ChaChaPoly_SHA512"
	pqPrologue              = "wg-mesh-pq-v1"

	pqIdentityFileMagic = "WGPQID01"
	pqPubCacheFileMagic = "WGPQPK01"
)

var (
	ErrUnknownRemotePQKey = errors.New("remote classic mceliece public key not in local cache")
	ErrPQKeyDigestInvalid = errors.New("remote classic mceliece public key does not match 32-byte key id")
	ErrPQKeyPinMismatch   = errors.New("remote peer pq key id does not match pinned 32-byte identity")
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
	t1 = hmacSHA512_32(prk, []byte{0x01})
	t2 = hmacSHA512_32(prk, t1[:], []byte{0x02})
	return t1, t2
}

func pqKDF3(ck Key, input []byte) (t1 Key, t2 Key, t3 Key) {
	prk := hmacSHA512_32(ck, input)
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

// ComputeShortID returns a deterministic non-zero 32-bit peer identifier for 5-byte single-layer relay forwarding.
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

func (ss *pqSymmetricState) mixHash(data []byte) {
	ss.h = sha512Hash32(ss.h[:], data)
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

// --- Local Persistent Classic McEliece Identity & 32B-Committed Peer Cache ---

// PQIdentity holds this node's long-term Classic McEliece static keypair and its 32-byte PQKeyID.
type PQIdentity struct {
	WGPub   Key
	PQKeyID Key
	SK      kem.PrivateKey
	SKBytes []byte
	PK      kem.PublicKey
	PKBytes []byte
}

// GeneratePQIdentity creates a fresh Classic McEliece-348864f static keypair bound to wgPub.
func GeneratePQIdentity(wgPub Key) (*PQIdentity, error) {
	sch := mceliece348864f.Scheme()
	pk, sk, err := sch.GenerateKeyPair()
	if err != nil {
		return nil, fmt.Errorf("mceliece348864f keygen: %w", err)
	}
	pkBytes, err := pk.MarshalBinary()
	if err != nil {
		return nil, err
	}
	skBytes, err := sk.MarshalBinary()
	if err != nil {
		return nil, err
	}
	return &PQIdentity{
		WGPub:   wgPub,
		PQKeyID: ComputePQKeyID(wgPub, pkBytes),
		SK:      sk,
		SKBytes: pkClone(skBytes),
		PK:      pk,
		PKBytes: pkClone(pkBytes),
	}, nil
}

// LoadOrGeneratePQIdentity loads a persisted Classic McEliece static keypair from path (if bound
// to the same wgPub) or generates and atomically persists a new one with mode 0600.
func LoadOrGeneratePQIdentity(path string, wgPub Key) (*PQIdentity, error) {
	if id, err := loadPQIdentity(path, wgPub); err == nil {
		return id, nil
	}
	id, err := GeneratePQIdentity(wgPub)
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

func loadPQIdentity(path string, wgPub Key) (*PQIdentity, error) {
	if path == "" {
		return nil, os.ErrNotExist
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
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
		WGPub:   wgPub,
		PQKeyID: ComputePQKeyID(wgPub, pkBytes),
		SK:      sk,
		SKBytes: skBytes,
		PK:      pk,
		PKBytes: pkBytes,
	}, nil
}

func savePQIdentity(path string, id *PQIdentity) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	buf := make([]byte, 0, 8+KeySize+4+len(id.SKBytes)+4+len(id.PKBytes))
	buf = append(buf, pqIdentityFileMagic...)
	buf = append(buf, id.WGPub[:]...)
	buf = binary.LittleEndian.AppendUint32(buf, uint32(len(id.SKBytes)))
	buf = append(buf, id.SKBytes...)
	buf = binary.LittleEndian.AppendUint32(buf, uint32(len(id.PKBytes)))
	buf = append(buf, id.PKBytes...)

	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, buf, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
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
	byPQID        map[Key]*CachedPQPeer
	byWGPub       map[Key]*CachedPQPeer
	pinnedByWGPub map[Key]Key    // wgPub -> pinned 32B PQKeyID
	pinnedByIP    map[string]Key // mesh IP -> pinned 32B PQKeyID
}

// NewPQKeyStore initializes a PQKeyStore backed by dir (may be empty for in-memory only) and loads all valid cached PKs.
func NewPQKeyStore(dir string) (*PQKeyStore, error) {
	st := &PQKeyStore{
		dir:           dir,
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
	}
	return st, nil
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

// CheckIPPin verifies that a peer claiming ip has a PQKeyID matching any user-configured 32-byte pin.
func (s *PQKeyStore) CheckIPPin(ip string, pqKeyID Key) error {
	s.mu.RLock()
	pinned, ok := s.pinnedByIP[strings.TrimSpace(ip)]
	s.mu.RUnlock()
	if !ok {
		return nil
	}
	if subtle.ConstantTimeCompare(pinned[:], pqKeyID[:]) != 1 {
		return fmt.Errorf("%w: ip=%s got=%s want=%s", ErrPQKeyPinMismatch, ip, pqKeyID.Short(), pinned.Short())
	}
	return nil
}

// Put verifies a received Classic McEliece public key against its committed 32-byte PQKeyID (and any pin),
// unpacks it, caches it in memory, and atomically writes it to disk.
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
	s.mu.RUnlock()
	if hasPin && subtle.ConstantTimeCompare(pinned[:], expectedPQID[:]) != 1 {
		return nil, fmt.Errorf("%w: wgpub=%s got=%s want=%s", ErrPQKeyPinMismatch, wgPub.Short(), expectedPQID.Short(), pinned.Short())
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

	if s.dir != "" {
		buf := make([]byte, 0, 8+KeySize+PQMcEliecePKSize)
		buf = append(buf, pqPubCacheFileMagic...)
		buf = append(buf, wgPub[:]...)
		buf = append(buf, pkCopy...)
		dest := filepath.Join(s.dir, expectedPQID.Hex()+".pk")
		tmp := dest + ".tmp"
		if err := os.WriteFile(tmp, buf, 0o600); err != nil {
			return nil, fmt.Errorf("write pq pk cache: %w", err)
		}
		if err := os.Rename(tmp, dest); err != nil {
			return nil, fmt.Errorf("rename pq pk cache: %w", err)
		}
	}

	s.mu.Lock()
	s.byPQID[expectedPQID] = rec
	s.byWGPub[wgPub] = rec
	s.mu.Unlock()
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
// Phase 0: 1-RTT PSK + Ephemeral sntrup761 + X25519 Bootstrap Handshake (Packets 0x05 & 0x06)
// Used ONLY when one side does not yet have the other's 261 KB Classic McEliece PK cached.
// ============================================================================================

type PQBootstrapState struct {
	ss           *pqSymmetricState
	localID      *PQIdentity
	netKeys      DerivedNetworkKeys
	localIndex   uint32
	ephSNTRUPSK  *sntrup761.PrivateKey
	ephX25519SK  Key
	completed    bool
	createdAt    time.Time
}

// NewPQBootstrapInitiator starts a 1-RTT Phase 0 PSK+Ephemeral-PQ handshake (1303 bytes, single MTU).
func NewPQBootstrapInitiator(localID *PQIdentity, netKeys DerivedNetworkKeys, localIndex uint32) (*PQBootstrapState, []byte, error) {
	epkPQ, eskPQ, err := sntrup761.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("sntrup761 keygen: %w", err)
	}
	ephXSK, ephXPK, err := GenerateKeyPair()
	if err != nil {
		return nil, nil, err
	}

	ss := newPQSymmetricState(pqBootstrapProtocolName)
	ss.mixKeyAndHash(netKeys.NoisePSK[:])
	ss.mixHash(epkPQ[:])
	ss.mixHash(ephXPK[:])
	ss.mixKey(ephXPK[:])

	ts := TAI64N(time.Now())
	plain := make([]byte, 0, KeySize+KeySize+TAI64NSize)
	plain = append(plain, localID.PQKeyID[:]...)
	plain = append(plain, localID.WGPub[:]...)
	plain = append(plain, ts[:]...)
	encID, err := ss.encryptAndHash(plain)
	if err != nil {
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
// Msg2 (0x06, 1188 bytes) and a BootstrapOnly TransportSession strictly for upper-layer PK sync.
func ConsumePQBootstrapInit(localID *PQIdentity, netKeys DerivedNetworkKeys, localIndex uint32, msg1 []byte) ([]byte, *TransportSession, error) {
	if len(msg1) != PQBootstrapInitSize || msg1[0] != PacketPQBootstrapInit {
		return nil, nil, ErrInvalidPacket
	}
	if !VerifyPQMAC1(netKeys.MAC1Key, msg1) {
		return nil, nil, ErrMAC1Failed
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
	ss.mixKeyAndHash(netKeys.NoisePSK[:])
	ss.mixHash(remoteEPKPQ[:])
	ss.mixHash(remoteEPKX[:])
	ss.mixKey(remoteEPKX[:])

	plain, err := ss.decryptAndHash(encID)
	if err != nil {
		return nil, nil, err
	}
	if len(plain) != KeySize+KeySize+TAI64NSize {
		return nil, nil, ErrInvalidPacket
	}
	var remotePQID, remoteWGPub Key
	var ts [TAI64NSize]byte
	copy(remotePQID[:], plain[0:KeySize])
	copy(remoteWGPub[:], plain[KeySize:2*KeySize])
	copy(ts[:], plain[2*KeySize:])
	if err := ValidateTimestamp(ts, time.Now()); err != nil {
		return nil, nil, err
	}

	// Encapsulate to initiator's ephemeral sntrup761 PK + ephemeral X25519 DH
	ectPQ, ssPQ, err := sntrup761.Encapsulate(rand.Reader, &remoteEPKPQ)
	if err != nil {
		return nil, nil, fmt.Errorf("sntrup761 encap: %w", err)
	}
	ephXSK, ephXPK, err := GenerateKeyPair()
	if err != nil {
		return nil, nil, err
	}
	eeX, err := DH(ephXSK, remoteEPKX)
	if err != nil {
		return nil, nil, err
	}

	ss.mixHash(ectPQ[:])
	ss.mixKey(ssPQ[:])
	ss.mixHash(ephXPK[:])
	ss.mixKey(eeX[:])

	respTS := TAI64N(time.Now())
	respPlain := make([]byte, 0, KeySize+KeySize+TAI64NSize)
	respPlain = append(respPlain, localID.PQKeyID[:]...)
	respPlain = append(respPlain, localID.WGPub[:]...)
	respPlain = append(respPlain, respTS[:]...)
	encResp, err := ss.encryptAndHash(respPlain)
	if err != nil {
		return nil, nil, err
	}

	pkt := make([]byte, 0, PQBootstrapRespSize)
	pkt = append(pkt, PacketPQBootstrapResp)
	pkt = binary.LittleEndian.AppendUint32(pkt, localIndex)
	pkt = binary.LittleEndian.AppendUint32(pkt, remoteIndex)
	pkt = append(pkt, ectPQ[:]...)
	pkt = append(pkt, ephXPK[:]...)
	pkt = append(pkt, encResp...)
	pkt = appendPQMAC1(netKeys.MAC1Key, pkt)

	kRecv, kSend := ss.split2()
	sess, err := newTransportSession(localIndex, remoteIndex, remoteWGPub, kSend, kRecv)
	if err != nil {
		return nil, nil, err
	}
	sess.RemotePQKeyID = remotePQID
	sess.IsBootstrap = true
	return pkt, sess, nil
}

// ConsumePQBootstrapResp completes Initiator side of Phase 0 in 1 RTT, returning a BootstrapOnly TransportSession.
func (bs *PQBootstrapState) ConsumePQBootstrapResp(msg2 []byte) (*TransportSession, error) {
	if bs.completed {
		return nil, ErrHandshakeComplete
	}
	if len(msg2) != PQBootstrapRespSize || msg2[0] != PacketPQBootstrapResp {
		return nil, ErrInvalidPacket
	}
	if !VerifyPQMAC1(bs.netKeys.MAC1Key, msg2) {
		return nil, ErrMAC1Failed
	}

	remoteIndex := binary.LittleEndian.Uint32(msg2[1:5])
	recvIndex := binary.LittleEndian.Uint32(msg2[5:9])
	if recvIndex != bs.localIndex {
		return nil, ErrInvalidPacket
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
	eeX, err := DH(bs.ephX25519SK, remoteEPKX)
	if err != nil {
		return nil, err
	}

	bs.ss.mixHash(ectPQ[:])
	bs.ss.mixKey(ssPQ[:])
	bs.ss.mixHash(remoteEPKX[:])
	bs.ss.mixKey(eeX[:])

	plain, err := bs.ss.decryptAndHash(encResp)
	if err != nil {
		return nil, err
	}
	if len(plain) != KeySize+KeySize+TAI64NSize {
		return nil, ErrInvalidPacket
	}
	var remotePQID, remoteWGPub Key
	var ts [TAI64NSize]byte
	copy(remotePQID[:], plain[0:KeySize])
	copy(remoteWGPub[:], plain[KeySize:2*KeySize])
	copy(ts[:], plain[2*KeySize:])
	if err := ValidateTimestamp(ts, time.Now()); err != nil {
		return nil, err
	}

	kSend, kRecv := bs.ss.split2()
	bs.completed = true
	sess, err := newTransportSession(bs.localIndex, remoteIndex, remoteWGPub, kSend, kRecv)
	if err != nil {
		return nil, err
	}
	sess.RemotePQKeyID = remotePQID
	sess.IsBootstrap = true
	return sess, nil
}

// ============================================================================================
// Phase 1: 1-RTT Single-MTU Full Post-Quantum Handshake (Packets 0x07 & 0x08)
// sntrup761 (ephemeral FS) + Classic McEliece-348864f (mutual static auth) + X25519 + SHA-512
// Msg 1 = 1367 B | Msg 2 = 1220 B (both fit in 1 RTT and a single MTU, even over Relay!)
// ============================================================================================

type PQHandshakeState struct {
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

// NewPQInitiatorHandshake builds the 1-RTT single-MTU PacketPQInit (0x07, 1367 bytes)
// using the responder's locally cached Classic McEliece public key.
func NewPQInitiatorHandshake(localID *PQIdentity, remote *CachedPQPeer, netKeys DerivedNetworkKeys, localIndex uint32) (*PQHandshakeState, []byte, error) {
	if localID == nil || remote == nil || remote.PK == nil {
		return nil, nil, ErrUnknownRemotePQKey
	}
	epkPQ, eskPQ, err := sntrup761.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("sntrup761 keygen: %w", err)
	}
	ephXSK, ephXPK, err := GenerateKeyPair()
	if err != nil {
		return nil, nil, err
	}
	mcCTR, ssMCR, err := mceliece348864f.Scheme().Encapsulate(remote.PK)
	if err != nil {
		return nil, nil, fmt.Errorf("mceliece encap to responder: %w", err)
	}

	ss := newPQSymmetricState(pqFullProtocolName)
	ss.mixKeyAndHash(netKeys.NoisePSK[:])
	ss.mixHash(remote.PQKeyID[:]) // Pre-message commitment to Responder's 32B static PQKeyID
	ss.mixHash(epkPQ[:])
	ss.mixHash(ephXPK[:])
	ss.mixHash(mcCTR)
	ss.mixKey(ssMCR)

	ts := TAI64N(time.Now())
	plain := make([]byte, 0, KeySize+TAI64NSize)
	plain = append(plain, localID.PQKeyID[:]...)
	plain = append(plain, ts[:]...)
	encInit, err := ss.encryptAndHash(plain)
	if err != nil {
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
// plus the ready-to-use 1-RTT TransportSession (with per-peer PQ WGPairPSK).
// If Responder authenticated the packet with its own McEliece SK but does not yet have the Initiator's
// Classic McEliece PK cached locally, it returns (nil, nil, initPQID, ErrUnknownRemotePQKey).
func ConsumePQInitAndCreateResp(localID *PQIdentity, store *PQKeyStore, netKeys DerivedNetworkKeys, localIndex uint32, msg1 []byte) ([]byte, *TransportSession, Key, error) {
	var initPQID Key
	if len(msg1) != PQInitSize || msg1[0] != PacketPQInit {
		return nil, nil, initPQID, ErrInvalidPacket
	}
	if !VerifyPQMAC1(netKeys.MAC1Key, msg1) {
		return nil, nil, initPQID, ErrMAC1Failed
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
		return nil, nil, initPQID, ErrDecryptFailed
	}

	ss := newPQSymmetricState(pqFullProtocolName)
	ss.mixKeyAndHash(netKeys.NoisePSK[:])
	ss.mixHash(localID.PQKeyID[:])
	ss.mixHash(remoteEPKPQ[:])
	ss.mixHash(remoteEPKX[:])
	ss.mixHash(mcCTR)
	ss.mixKey(ssMCR)

	plain, err := ss.decryptAndHash(encInit)
	if err != nil {
		return nil, nil, initPQID, err
	}
	if len(plain) != KeySize+TAI64NSize {
		return nil, nil, initPQID, ErrInvalidPacket
	}
	var ts [TAI64NSize]byte
	copy(initPQID[:], plain[0:KeySize])
	copy(ts[:], plain[KeySize:])
	if err := ValidateTimestamp(ts, time.Now()); err != nil {
		return nil, nil, initPQID, err
	}

	// Look up Initiator's verified Classic McEliece PK from local 32B-indexed cache
	remotePeer, ok := store.GetByPQID(initPQID)
	if !ok {
		return nil, nil, initPQID, ErrUnknownRemotePQKey
	}

	// Responder ephemeral sntrup761 + X25519 + static McEliece encapsulation to Initiator
	ectPQ, ssPQ, err := sntrup761.Encapsulate(rand.Reader, &remoteEPKPQ)
	if err != nil {
		return nil, nil, initPQID, fmt.Errorf("sntrup761 encap: %w", err)
	}
	ephXSK, ephXPK, err := GenerateKeyPair()
	if err != nil {
		return nil, nil, initPQID, err
	}
	eeX, err := DH(ephXSK, remoteEPKX)
	if err != nil {
		return nil, nil, initPQID, err
	}
	mcCTI, ssMCI, err := mceliece348864f.Scheme().Encapsulate(remotePeer.PK)
	if err != nil {
		return nil, nil, initPQID, fmt.Errorf("mceliece encap to initiator: %w", err)
	}

	ss.mixHash(ectPQ[:])
	ss.mixKey(ssPQ[:])
	ss.mixHash(ephXPK[:])
	ss.mixKey(eeX[:])

	respTS := TAI64N(time.Now())
	respPlain := make([]byte, 0, PQMcElieceCTSize+TAI64NSize)
	respPlain = append(respPlain, mcCTI...)
	respPlain = append(respPlain, respTS[:]...)
	encResp, err := ss.encryptAndHash(respPlain)
	if err != nil {
		return nil, nil, initPQID, err
	}

	// Mix initiator-static McEliece shared secret into chaining key AFTER encrypting mcCTI
	// so Initiator MUST possess its own Classic McEliece SK to derive valid transport/WG keys!
	ss.mixKeyAndHash(ssMCI)

	pkt := make([]byte, 0, PQRespSize)
	pkt = append(pkt, PacketPQResp)
	pkt = binary.LittleEndian.AppendUint32(pkt, localIndex)
	pkt = binary.LittleEndian.AppendUint32(pkt, remoteIndex)
	pkt = append(pkt, ectPQ[:]...)
	pkt = append(pkt, ephXPK[:]...)
	pkt = append(pkt, encResp...)
	pkt = appendPQMAC1(netKeys.MAC1Key, pkt)

	kRecv, kSend, wgPairPSK := ss.split3()
	sess, err := newTransportSession(localIndex, remoteIndex, remotePeer.WGPub, kSend, kRecv)
	if err != nil {
		return nil, nil, initPQID, err
	}
	sess.RemotePQKeyID = remotePeer.PQKeyID
	sess.WGPairPSK = wgPairPSK
	sess.IsPQFull = true
	return pkt, sess, initPQID, nil
}

// ConsumePQResp finishes Initiator side of the 1-RTT single-MTU handshake upon receiving PacketPQResp (0x08).
func (hs *PQHandshakeState) ConsumePQResp(msg2 []byte) (*TransportSession, error) {
	if hs.completed {
		return nil, ErrHandshakeComplete
	}
	if len(msg2) != PQRespSize || msg2[0] != PacketPQResp {
		return nil, ErrInvalidPacket
	}
	if !VerifyPQMAC1(hs.netKeys.MAC1Key, msg2) {
		return nil, ErrMAC1Failed
	}

	remoteIndex := binary.LittleEndian.Uint32(msg2[1:5])
	recvIndex := binary.LittleEndian.Uint32(msg2[5:9])
	if recvIndex != hs.localIndex {
		return nil, ErrInvalidPacket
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
	eeX, err := DH(hs.ephX25519SK, remoteEPKX)
	if err != nil {
		return nil, err
	}

	hs.ss.mixHash(ectPQ[:])
	hs.ss.mixKey(ssPQ[:])
	hs.ss.mixHash(remoteEPKX[:])
	hs.ss.mixKey(eeX[:])

	plain, err := hs.ss.decryptAndHash(encResp)
	if err != nil {
		return nil, err
	}
	if len(plain) != PQMcElieceCTSize+TAI64NSize {
		return nil, ErrInvalidPacket
	}
	mcCTI := plain[0:PQMcElieceCTSize]
	var ts [TAI64NSize]byte
	copy(ts[:], plain[PQMcElieceCTSize:])
	if err := ValidateTimestamp(ts, time.Now()); err != nil {
		return nil, err
	}

	ssMCI, err := mceliece348864f.Scheme().Decapsulate(hs.localID.SK, mcCTI)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	hs.ss.mixKeyAndHash(ssMCI)

	kSend, kRecv, wgPairPSK := hs.ss.split3()
	hs.completed = true
	sess, err := newTransportSession(hs.localIndex, remoteIndex, hs.remotePeer.WGPub, kSend, kRecv)
	if err != nil {
		return nil, err
	}
	sess.RemotePQKeyID = hs.remotePeer.PQKeyID
	sess.WGPairPSK = wgPairPSK
	sess.IsPQFull = true
	return sess, nil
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

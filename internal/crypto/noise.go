package crypto

import (
	"crypto/cipher"
	"crypto/hmac"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"sync"
	"time"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// Wire packet types (disjoint from 'd' = 0x64 used by BEP 5 DHT bencoded packets)
	PacketHandshakeInit  byte = 0x01
	PacketHandshakeResp  byte = 0x02
	PacketHandshakeFinal byte = 0x03
	PacketTransportData  byte = 0x04

	MAC1Size    = 16
	TAI64NSize  = 12
	AEADTagSize = 16

	noiseProtocolName = "Noise_XXpsk0_25519_ChaChaPoly_BLAKE2s"
	noisePrologue     = "wg-mesh-v1"

	// MaxHandshakeSkew is the maximum acceptable clock drift for TAI64N timestamps.
	MaxHandshakeSkew = 120 * time.Second
)

var (
	ErrInvalidPacket     = errors.New("invalid packet")
	ErrMAC1Failed        = errors.New("mac1 authentication failed")
	ErrDecryptFailed     = errors.New("aead decryption failed")
	ErrReplayDetected    = errors.New("replay packet detected")
	ErrTimestampSkew     = errors.New("handshake timestamp outside allowed window")
	ErrHandshakeComplete = errors.New("handshake already completed")
)

// TAI64N creates a 12-byte WireGuard-style TAI64N timestamp (8B big-endian secs + 4B nsec).
func TAI64N(t time.Time) [TAI64NSize]byte {
	const tai64EpochOffset uint64 = 4611686018427387914 // 2^62 + 10
	var out [TAI64NSize]byte
	secs := uint64(t.Unix()) + tai64EpochOffset
	nsec := uint32(t.Nanosecond())
	binary.BigEndian.PutUint64(out[0:8], secs)
	binary.BigEndian.PutUint32(out[8:12], nsec)
	return out
}

// ParseTAI64N decodes a 12-byte TAI64N timestamp back to time.Time.
func ParseTAI64N(b []byte) (time.Time, error) {
	const tai64EpochOffset uint64 = 4611686018427387914
	if len(b) != TAI64NSize {
		return time.Time{}, ErrInvalidPacket
	}
	secs := binary.BigEndian.Uint64(b[0:8])
	nsec := binary.BigEndian.Uint32(b[8:12])
	if secs < tai64EpochOffset || nsec >= 1_000_000_000 {
		return time.Time{}, ErrTimestampSkew
	}
	return time.Unix(int64(secs-tai64EpochOffset), int64(nsec)), nil
}

// ValidateTimestamp verifies that a TAI64N timestamp is within MaxHandshakeSkew of now.
func ValidateTimestamp(ts [TAI64NSize]byte, now time.Time) error {
	t, err := ParseTAI64N(ts[:])
	if err != nil {
		return err
	}
	diff := now.Sub(t)
	if diff < 0 {
		diff = -diff
	}
	if diff > MaxHandshakeSkew {
		return fmt.Errorf("%w: skew=%v", ErrTimestampSkew, diff)
	}
	return nil
}

// VerifyMAC1 verifies the trailing 16-byte WireGuard-style MAC1 in constant time.
func VerifyMAC1(mac1Key Key, pkt []byte) bool {
	if len(pkt) <= MAC1Size {
		return false
	}
	body := pkt[:len(pkt)-MAC1Size]
	got := pkt[len(pkt)-MAC1Size:]
	expected := ComputeMAC1(mac1Key, body)
	return subtle.ConstantTimeCompare(got, expected[:]) == 1
}

// appendMAC1 computes and appends the 16-byte MAC1 to pkt.
func appendMAC1(mac1Key Key, pkt []byte) []byte {
	mac := ComputeMAC1(mac1Key, pkt)
	return append(pkt, mac[:]...)
}

// --- Noise_XXpsk0_25519_ChaChaPoly_BLAKE2s primitives (matching WireGuard's exact crypto primitives) ---

func blake2sHash(chunks ...[]byte) Key {
	h, _ := blake2s.New256(nil)
	for _, c := range chunks {
		h.Write(c)
	}
	var out Key
	copy(out[:], h.Sum(nil))
	return out
}

func hmacBlake2s(key Key, data ...[]byte) Key {
	mac := hmac.New(func() hash.Hash {
		h, _ := blake2s.New256(nil)
		return h
	}, key[:])
	for _, d := range data {
		mac.Write(d)
	}
	var out Key
	copy(out[:], mac.Sum(nil))
	return out
}

func kdf2(ck Key, input []byte) (t1 Key, t2 Key) {
	prk := hmacBlake2s(ck, input)
	t1 = hmacBlake2s(prk, []byte{0x01})
	t2 = hmacBlake2s(prk, t1[:], []byte{0x02})
	return t1, t2
}

func kdf3(ck Key, input []byte) (t1 Key, t2 Key, t3 Key) {
	prk := hmacBlake2s(ck, input)
	t1 = hmacBlake2s(prk, []byte{0x01})
	t2 = hmacBlake2s(prk, t1[:], []byte{0x02})
	t3 = hmacBlake2s(prk, t2[:], []byte{0x03})
	return t1, t2, t3
}

type symmetricState struct {
	ck     Key
	h      Key
	k      Key
	hasKey bool
	nonce  uint64
}

func newSymmetricState() *symmetricState {
	ss := &symmetricState{}
	// len(noiseProtocolName) == 37 > 32, so ck = HASH(protocol_name) per Noise spec §5.2
	ss.ck = blake2sHash([]byte(noiseProtocolName))
	ss.h = blake2sHash(ss.ck[:], []byte(noisePrologue))
	return ss
}

func (ss *symmetricState) mixHash(data []byte) {
	ss.h = blake2sHash(ss.h[:], data)
}

func (ss *symmetricState) mixKey(ikm []byte) {
	ss.ck, ss.k = kdf2(ss.ck, ikm)
	ss.hasKey = true
	ss.nonce = 0
}

func (ss *symmetricState) mixKeyAndHash(ikm []byte) {
	var tempH Key
	ss.ck, tempH, ss.k = kdf3(ss.ck, ikm)
	ss.mixHash(tempH[:])
	ss.hasKey = true
	ss.nonce = 0
}

func makeNonce(n uint64) [chacha20poly1305.NonceSize]byte {
	var nonce [chacha20poly1305.NonceSize]byte
	// WireGuard/Noise uses 4 zero bytes + 8-byte little-endian counter
	binary.LittleEndian.PutUint64(nonce[4:], n)
	return nonce
}

func (ss *symmetricState) encryptAndHash(plaintext []byte) ([]byte, error) {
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

func (ss *symmetricState) decryptAndHash(ciphertext []byte) ([]byte, error) {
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

func (ss *symmetricState) split() (k1 Key, k2 Key) {
	return kdf2(ss.ck, nil)
}

// HandshakeState tracks an in-progress Noise_XXpsk0 handshake.
type HandshakeState struct {
	ss            *symmetricState
	initiator     bool
	localStatic   Key
	localStaticPu Key
	localEphPriv  Key
	localEphPub   Key
	remoteEphPub  Key
	remoteStatic  Key
	netKeys       DerivedNetworkKeys
	localIndex    uint32
	remoteIndex   uint32
	completed     bool
	createdAt     time.Time
}

// NewInitiatorHandshake starts a Noise_XXpsk0 handshake as initiator.
// Msg1 wire format:
//   [0]     Type = 0x01
//   [1..5]  SenderIndex (uint32 LE)
//   [5..37] EphemeralPub E_i (32B)
//   [37..N-16] Encrypted TAI64N payload (12 + 16 = 28B)
//   [N-16..N]  MAC1 (16B)
func NewInitiatorHandshake(localStaticPriv, localStaticPub Key, netKeys DerivedNetworkKeys, localIndex uint32) (*HandshakeState, []byte, error) {
	ephPriv, ephPub, err := GenerateKeyPair()
	if err != nil {
		return nil, nil, err
	}
	hs := &HandshakeState{
		ss:            newSymmetricState(),
		initiator:     true,
		localStatic:   localStaticPriv,
		localStaticPu: localStaticPub,
		localEphPriv:  ephPriv,
		localEphPub:   ephPub,
		netKeys:       netKeys,
		localIndex:    localIndex,
		createdAt:     time.Now(),
	}

	// Noise_XXpsk0 Msg1: -> psk, e
	hs.ss.mixKeyAndHash(netKeys.NoisePSK[:])
	hs.ss.mixHash(ephPub[:])
	hs.ss.mixKey(ephPub[:]) // Noise PSK spec §9.2: e also calls MixKey(e)

	ts := TAI64N(time.Now())
	encTS, err := hs.ss.encryptAndHash(ts[:])
	if err != nil {
		return nil, nil, err
	}

	pkt := make([]byte, 0, 1+4+KeySize+len(encTS)+MAC1Size)
	pkt = append(pkt, PacketHandshakeInit)
	pkt = binary.LittleEndian.AppendUint32(pkt, localIndex)
	pkt = append(pkt, ephPub[:]...)
	pkt = append(pkt, encTS...)
	pkt = appendMAC1(netKeys.MAC1Key, pkt)
	return hs, pkt, nil
}

// ConsumeMsg1AndCreateMsg2 validates Msg1 (MAC1, PSK AEAD, TAI64N) and produces Msg2.
// Msg2 wire format:
//   [0]        Type = 0x02
//   [1..5]     SenderIndex (uint32 LE)
//   [5..9]     ReceiverIndex (uint32 LE)
//   [9..41]    EphemeralPub E_r (32B)
//   [41..89]   Encrypted Responder StaticPub S_r (32 + 16 = 48B)
//   [89..117]  Encrypted TAI64N payload (12 + 16 = 28B)
//   [117..133] MAC1 (16B)
func ConsumeMsg1AndCreateMsg2(localStaticPriv, localStaticPub Key, netKeys DerivedNetworkKeys, localIndex uint32, msg1 []byte) (*HandshakeState, []byte, [TAI64NSize]byte, error) {
	var tsOut [TAI64NSize]byte
	expectedLen := 1 + 4 + KeySize + (TAI64NSize + AEADTagSize) + MAC1Size
	if len(msg1) != expectedLen || msg1[0] != PacketHandshakeInit {
		return nil, nil, tsOut, ErrInvalidPacket
	}
	if !VerifyMAC1(netKeys.MAC1Key, msg1) {
		return nil, nil, tsOut, ErrMAC1Failed
	}

	remoteIndex := binary.LittleEndian.Uint32(msg1[1:5])
	var remoteEph Key
	copy(remoteEph[:], msg1[5:37])
	encTS := msg1[37 : len(msg1)-MAC1Size]

	ss := newSymmetricState()
	// Replay Msg1: -> psk, e
	ss.mixKeyAndHash(netKeys.NoisePSK[:])
	ss.mixHash(remoteEph[:])
	ss.mixKey(remoteEph[:])

	ptTS, err := ss.decryptAndHash(encTS)
	if err != nil {
		return nil, nil, tsOut, err
	}
	if len(ptTS) != TAI64NSize {
		return nil, nil, tsOut, ErrInvalidPacket
	}
	copy(tsOut[:], ptTS)
	if err := ValidateTimestamp(tsOut, time.Now()); err != nil {
		return nil, nil, tsOut, err
	}

	// Build Msg2: <- e, ee, s, es
	ephPriv, ephPub, err := GenerateKeyPair()
	if err != nil {
		return nil, nil, tsOut, err
	}
	ss.mixHash(ephPub[:])
	ss.mixKey(ephPub[:]) // Noise PSK spec §9.2

	ee, err := DH(ephPriv, remoteEph)
	if err != nil {
		return nil, nil, tsOut, err
	}
	ss.mixKey(ee[:])

	encStatic, err := ss.encryptAndHash(localStaticPub[:])
	if err != nil {
		return nil, nil, tsOut, err
	}

	// Responder proves ownership of localStaticPriv via es = DH(s_r, E_i)
	es, err := DH(localStaticPriv, remoteEph)
	if err != nil {
		return nil, nil, tsOut, err
	}
	ss.mixKey(es[:])

	respTS := TAI64N(time.Now())
	encRespTS, err := ss.encryptAndHash(respTS[:])
	if err != nil {
		return nil, nil, tsOut, err
	}

	hs := &HandshakeState{
		ss:            ss,
		initiator:     false,
		localStatic:   localStaticPriv,
		localStaticPu: localStaticPub,
		localEphPriv:  ephPriv,
		localEphPub:   ephPub,
		remoteEphPub:  remoteEph,
		netKeys:       netKeys,
		localIndex:    localIndex,
		remoteIndex:   remoteIndex,
		createdAt:     time.Now(),
	}

	pkt := make([]byte, 0, 1+4+4+KeySize+len(encStatic)+len(encRespTS)+MAC1Size)
	pkt = append(pkt, PacketHandshakeResp)
	pkt = binary.LittleEndian.AppendUint32(pkt, localIndex)
	pkt = binary.LittleEndian.AppendUint32(pkt, remoteIndex)
	pkt = append(pkt, ephPub[:]...)
	pkt = append(pkt, encStatic...)
	pkt = append(pkt, encRespTS...)
	pkt = appendMAC1(netKeys.MAC1Key, pkt)
	return hs, pkt, tsOut, nil
}

// ConsumeMsg2AndCreateMsg3 completes initiator side of Noise_XXpsk0, returning Msg3,
// the cryptographically verified responder public key, and the transport session.
// Msg3 wire format:
//   [0]       Type = 0x03
//   [1..5]    SenderIndex (uint32 LE)
//   [5..9]    ReceiverIndex (uint32 LE)
//   [9..57]   Encrypted Initiator StaticPub S_i (32 + 16 = 48B)
//   [57..N-16] Encrypted payload (len + 16B)
//   [N-16..N] MAC1 (16B)
func (hs *HandshakeState) ConsumeMsg2AndCreateMsg3(msg2 []byte, payload []byte) ([]byte, *TransportSession, error) {
	if hs.completed || !hs.initiator {
		return nil, nil, ErrHandshakeComplete
	}
	expectedLen := 1 + 4 + 4 + KeySize + (KeySize + AEADTagSize) + (TAI64NSize + AEADTagSize) + MAC1Size
	if len(msg2) != expectedLen || msg2[0] != PacketHandshakeResp {
		return nil, nil, ErrInvalidPacket
	}
	if !VerifyMAC1(hs.netKeys.MAC1Key, msg2) {
		return nil, nil, ErrMAC1Failed
	}

	remoteIndex := binary.LittleEndian.Uint32(msg2[1:5])
	recvIndex := binary.LittleEndian.Uint32(msg2[5:9])
	if recvIndex != hs.localIndex {
		return nil, nil, ErrInvalidPacket
	}

	var remoteEph Key
	copy(remoteEph[:], msg2[9:41])
	encStatic := msg2[41:89]
	encRespTS := msg2[89 : len(msg2)-MAC1Size]

	// Consume Msg2: <- e, ee, s, es
	hs.ss.mixHash(remoteEph[:])
	hs.ss.mixKey(remoteEph[:])

	ee, err := DH(hs.localEphPriv, remoteEph)
	if err != nil {
		return nil, nil, err
	}
	hs.ss.mixKey(ee[:])

	remoteStaticBytes, err := hs.ss.decryptAndHash(encStatic)
	if err != nil {
		return nil, nil, err
	}
	if len(remoteStaticBytes) != KeySize {
		return nil, nil, ErrInvalidPacket
	}
	copy(hs.remoteStatic[:], remoteStaticBytes)

	es, err := DH(hs.localEphPriv, hs.remoteStatic)
	if err != nil {
		return nil, nil, err
	}
	hs.ss.mixKey(es[:])

	respTSBytes, err := hs.ss.decryptAndHash(encRespTS)
	if err != nil {
		return nil, nil, err
	}
	var respTS [TAI64NSize]byte
	copy(respTS[:], respTSBytes)
	if err := ValidateTimestamp(respTS, time.Now()); err != nil {
		return nil, nil, err
	}

	hs.remoteEphPub = remoteEph
	hs.remoteIndex = remoteIndex

	// Build Msg3: -> s, se
	encLocalStatic, err := hs.ss.encryptAndHash(hs.localStaticPu[:])
	if err != nil {
		return nil, nil, err
	}
	// Initiator proves ownership of localStaticPriv via se = DH(s_i, E_r)
	se, err := DH(hs.localStatic, hs.remoteEphPub)
	if err != nil {
		return nil, nil, err
	}
	hs.ss.mixKey(se[:])

	encPayload, err := hs.ss.encryptAndHash(payload)
	if err != nil {
		return nil, nil, err
	}

	pkt := make([]byte, 0, 1+4+4+len(encLocalStatic)+len(encPayload)+MAC1Size)
	pkt = append(pkt, PacketHandshakeFinal)
	pkt = binary.LittleEndian.AppendUint32(pkt, hs.localIndex)
	pkt = binary.LittleEndian.AppendUint32(pkt, hs.remoteIndex)
	pkt = append(pkt, encLocalStatic...)
	pkt = append(pkt, encPayload...)
	pkt = appendMAC1(hs.netKeys.MAC1Key, pkt)

	kSend, kRecv := hs.ss.split()
	hs.completed = true
	sess, err := newTransportSession(hs.localIndex, hs.remoteIndex, hs.remoteStatic, kSend, kRecv)
	if err != nil {
		return nil, nil, err
	}
	return pkt, sess, nil
}

// ConsumeMsg3 completes responder side of Noise_XXpsk0, returning the verified initiator public key,
// decrypted payload, and bidirectional transport session.
func (hs *HandshakeState) ConsumeMsg3(msg3 []byte) ([]byte, *TransportSession, error) {
	if hs.completed || hs.initiator {
		return nil, nil, ErrHandshakeComplete
	}
	minLen := 1 + 4 + 4 + (KeySize + AEADTagSize) + AEADTagSize + MAC1Size
	if len(msg3) < minLen || msg3[0] != PacketHandshakeFinal {
		return nil, nil, ErrInvalidPacket
	}
	if !VerifyMAC1(hs.netKeys.MAC1Key, msg3) {
		return nil, nil, ErrMAC1Failed
	}

	remoteIndex := binary.LittleEndian.Uint32(msg3[1:5])
	recvIndex := binary.LittleEndian.Uint32(msg3[5:9])
	if recvIndex != hs.localIndex || remoteIndex != hs.remoteIndex {
		return nil, nil, ErrInvalidPacket
	}

	encStatic := msg3[9 : 9+KeySize+AEADTagSize]
	encPayload := msg3[9+KeySize+AEADTagSize : len(msg3)-MAC1Size]

	remoteStaticBytes, err := hs.ss.decryptAndHash(encStatic)
	if err != nil {
		return nil, nil, err
	}
	if len(remoteStaticBytes) != KeySize {
		return nil, nil, ErrInvalidPacket
	}
	copy(hs.remoteStatic[:], remoteStaticBytes)

	se, err := DH(hs.localEphPriv, hs.remoteStatic)
	if err != nil {
		return nil, nil, err
	}
	hs.ss.mixKey(se[:])

	payload, err := hs.ss.decryptAndHash(encPayload)
	if err != nil {
		return nil, nil, err
	}

	kRecv, kSend := hs.ss.split()
	hs.completed = true
	sess, err := newTransportSession(hs.localIndex, hs.remoteIndex, hs.remoteStatic, kSend, kRecv)
	if err != nil {
		return nil, nil, err
	}
	return payload, sess, nil
}

func (hs *HandshakeState) RemoteStatic() Key { return hs.remoteStatic }
func (hs *HandshakeState) LocalIndex() uint32 { return hs.localIndex }
func (hs *HandshakeState) CreatedAt() time.Time { return hs.createdAt }

// TransportSession provides authenticated ChaCha20-Poly1305 encryption with sliding replay protection.
type TransportSession struct {
	LocalIndex    uint32
	RemoteIndex   uint32
	RemotePub     Key
	RemotePQKeyID Key  // 32-byte SHA-512 commitment to peer's (WGPub || ClassicMcEliecePK)
	WGPairPSK     Key  // Per-peer 32-byte PQ-derived WireGuard PresharedKey (set on full PQ handshakes)
	IsBootstrap   bool // True for Phase 0 PSK+ephemeral-PQ sessions (restricted strictly to PK sync)
	IsPQFull      bool // True for Phase 1 1-RTT sntrup761+mceliece348864f+x25519 sessions
	CreatedAt     time.Time

	sendMu    sync.Mutex
	sendAEAD  cipher.AEAD
	sendNonce uint64

	recvMu     sync.Mutex
	recvAEAD   cipher.AEAD
	recvMax    uint64
	recvWindow [32]uint64 // 2048-packet sliding window (RFC 6479 / WireGuard standard)
	recvInit   bool
}

const replayWindowSize = 2048 // 32 * 64 bits

func newTransportSession(localIdx, remoteIdx uint32, remotePub, kSend, kRecv Key) (*TransportSession, error) {
	sendAEAD, err := chacha20poly1305.New(kSend[:])
	if err != nil {
		return nil, err
	}
	recvAEAD, err := chacha20poly1305.New(kRecv[:])
	if err != nil {
		return nil, err
	}
	return &TransportSession{
		LocalIndex:  localIdx,
		RemoteIndex: remoteIdx,
		RemotePub:   remotePub,
		CreatedAt:   time.Now(),
		sendAEAD:    sendAEAD,
		recvAEAD:    recvAEAD,
	}, nil
}

// Encrypt wraps plaintext into a WireGuard-like transport packet:
//   [0]     Type = 0x04
//   [1..5]  ReceiverIndex (uint32 LE)
//   [5..13] Counter (uint64 LE)
//   [13..]  ChaCha20-Poly1305 ciphertext + 16B tag
func (s *TransportSession) Encrypt(plaintext []byte) []byte {
	s.sendMu.Lock()
	counter := s.sendNonce
	s.sendNonce++
	s.sendMu.Unlock()

	nonce := makeNonce(counter)
	header := make([]byte, 13, 13+len(plaintext)+AEADTagSize)
	header[0] = PacketTransportData
	binary.LittleEndian.PutUint32(header[1:5], s.RemoteIndex)
	binary.LittleEndian.PutUint64(header[5:13], counter)
	return s.sendAEAD.Seal(header, nonce[:], plaintext, header[:13])
}

// Decrypt authenticates and decrypts a transport packet, enforcing replay protection.
func (s *TransportSession) Decrypt(pkt []byte) ([]byte, error) {
	if len(pkt) < 13+AEADTagSize || pkt[0] != PacketTransportData {
		return nil, ErrInvalidPacket
	}
	recvIdx := binary.LittleEndian.Uint32(pkt[1:5])
	if recvIdx != s.LocalIndex {
		return nil, ErrInvalidPacket
	}
	counter := binary.LittleEndian.Uint64(pkt[5:13])

	s.recvMu.Lock()
	defer s.recvMu.Unlock()

	// Check replay window BEFORE expensive decrypt (only commit after successful AEAD open!)
	if s.recvInit {
		if counter <= s.recvMax {
			diff := s.recvMax - counter
			if diff >= replayWindowSize {
				return nil, ErrReplayDetected
			}
			block := (counter >> 6) & 31
			bit := uint64(1) << (counter & 63)
			if (s.recvWindow[block] & bit) != 0 {
				return nil, ErrReplayDetected
			}
		}
	}

	nonce := makeNonce(counter)
	pt, err := s.recvAEAD.Open(nil, nonce[:], pkt[13:], pkt[:13])
	if err != nil {
		return nil, ErrDecryptFailed
	}

	// Commit counter into 2048-packet RFC 6479 sliding window
	if !s.recvInit {
		s.recvInit = true
		s.recvMax = counter
		s.recvWindow = [32]uint64{}
		s.recvWindow[(counter>>6)&31] = uint64(1) << (counter & 63)
	} else if counter > s.recvMax {
		oldBlock := s.recvMax >> 6
		newBlock := counter >> 6
		deltaBlocks := newBlock - oldBlock
		if deltaBlocks >= 32 {
			s.recvWindow = [32]uint64{}
		} else {
			for b := oldBlock + 1; b <= newBlock; b++ {
				s.recvWindow[b&31] = 0
			}
		}
		s.recvWindow[newBlock&31] |= uint64(1) << (counter & 63)
		s.recvMax = counter
	} else {
		s.recvWindow[(counter>>6)&31] |= uint64(1) << (counter & 63)
	}
	return pt, nil
}

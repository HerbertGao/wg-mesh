package crypto

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/curve25519"
)

const (
	KeySize = 32

	// DefaultInfoHashRotationWindow is the time window for rotating BitTorrent DHT/Tracker InfoHash
	// to reduce long-term passive correlation on public discovery infrastructure.
	DefaultInfoHashRotationWindow = 24 * time.Hour

	// DefaultInfoHashOverlapWindow is the symmetric pre-warm + grace overlap duration around every
	// rotation boundary (e.g. 22:00-24:00 UTC pre-warm next epoch, 00:00-02:00 UTC grace previous epoch),
	// giving a 4-hour dual-announce transition window with zero discovery gap and tolerance for clock skew.
	DefaultInfoHashOverlapWindow = 2 * time.Hour
)

// Key represents a 32-byte cryptographic key (Curve25519 private/public or symmetric PSK).
type Key [KeySize]byte

func (k Key) IsZero() bool {
	var zero Key
	return k == zero
}

// Zero overwrites key material in place.
func (k *Key) Zero() {
	if k == nil {
		return
	}
	for i := range k {
		k[i] = 0
	}
}

// ZeroBytes overwrites a byte slice in place to minimize secret lifetime in memory.
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func (k Key) Base64() string {
	return base64.StdEncoding.EncodeToString(k[:])
}

func (k Key) Hex() string {
	return hex.EncodeToString(k[:])
}

func (k Key) Short() string {
	b64 := k.Base64()
	if len(b64) > 12 {
		return b64[:12] + "..."
	}
	return b64
}

func ParseKey(s string) (Key, error) {
	s = strings.TrimSpace(s)
	var k Key
	if s == "" {
		return k, errors.New("empty key")
	}
	if len(s) == 64 {
		b, err := hex.DecodeString(s)
		if err == nil && len(b) == KeySize {
			copy(k[:], b)
			return k, nil
		}
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		// Also try raw URL / raw standard base64
		if b2, err2 := base64.RawStdEncoding.DecodeString(s); err2 == nil && len(b2) == KeySize {
			copy(k[:], b2)
			return k, nil
		}
		if b3, err3 := base64.URLEncoding.DecodeString(s); err3 == nil && len(b3) == KeySize {
			copy(k[:], b3)
			return k, nil
		}
		return k, fmt.Errorf("invalid key encoding: %w", err)
	}
	if len(b) != KeySize {
		return k, fmt.Errorf("invalid key length %d, want %d", len(b), KeySize)
	}
	copy(k[:], b)
	return k, nil
}

// GeneratePSK creates a cryptographically secure 256-bit random Pre-Shared Key.
func GeneratePSK() (Key, error) {
	var k Key
	if _, err := rand.Read(k[:]); err != nil {
		return k, fmt.Errorf("rand.Read: %w", err)
	}
	return k, nil
}

// GenerateKeyPair generates a WireGuard-compatible Curve25519 private and public keypair.
func GenerateKeyPair() (priv Key, pub Key, err error) {
	if _, err = rand.Read(priv[:]); err != nil {
		return priv, pub, fmt.Errorf("rand.Read: %w", err)
	}
	// Standard WireGuard / Curve25519 clamping
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64

	pub, err = PublicKeyFromPrivate(priv)
	return priv, pub, err
}

// PublicKeyFromPrivate derives the Curve25519 public key from a private key.
func PublicKeyFromPrivate(priv Key) (Key, error) {
	var pub Key
	out, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return pub, fmt.Errorf("x25519 basepoint: %w", err)
	}
	copy(pub[:], out)
	return pub, nil
}

// DH performs Curve25519 Diffie-Hellman shared secret computation.
func DH(priv, pub Key) (Key, error) {
	var out Key
	shared, err := curve25519.X25519(priv[:], pub[:])
	if err != nil {
		return out, fmt.Errorf("x25519 dh: %w", err)
	}
	copy(out[:], shared)
	return out, nil
}

// DerivedNetworkKeys holds domain-separated cryptographic keys derived from the master PSK.
// External observers seeing InfoHash on DHT/Trackers cannot reverse the master PSK or other keys.
type DerivedNetworkKeys struct {
	InfoHash       [20]byte // Static 20-byte BitTorrent DHT & Tracker info_hash
	InfoHashKey    Key      // 32-byte key for deriving time-window rotating discovery info_hashes
	MAC1Key        Key      // 32-byte key for WireGuard-style stateless MAC1 packet authentication
	NoisePSK       Key      // 32-byte PSK mixed into PQ handshakes
	WGPresharedKey Key      // 32-byte fallback WireGuard [Peer] PresharedKey

	// Domain-separated keys for REALITY-PSK TLS camouflage (zero-config, single-PSK).
	TLSRealityPriv Key     // 32-byte clamped X25519 key for REALITY-PSK ClientHello.SessionId ECDH
	TLSRealityPub  Key     // 32-byte corresponding X25519 public key
	TLSShortID     [8]byte // 8-byte domain-separated REALITY ShortID
	TLSPaddingSeed Key     // 32-byte seed for first-N-frame padding and secret path derivation
}

func deriveDomainKey(domain string, psk Key) Key {
	h, _ := blake2s.New256(psk[:])
	h.Write([]byte(domain))
	var out Key
	copy(out[:], h.Sum(nil))
	return out
}

// DeriveNetworkKeys derives all domain-separated keys from the master PSK and subnet CIDR.
func DeriveNetworkKeys(psk Key, subnetCIDR string) DerivedNetworkKeys {
	var d DerivedNetworkKeys
	ihFull := deriveDomainKey("wg-mesh-v1:bt-infohash:"+subnetCIDR, psk)
	copy(d.InfoHash[:], ihFull[:20])
	d.InfoHashKey = deriveDomainKey("wg-mesh-v2:bt-infohash-rot:"+subnetCIDR, psk)
	d.MAC1Key = deriveDomainKey("wg-mesh-v1:mac1-key:"+subnetCIDR, psk)
	d.NoisePSK = deriveDomainKey("wg-mesh-v1:noise-psk:"+subnetCIDR, psk)
	d.WGPresharedKey = deriveDomainKey("wg-mesh-v1:wg-data-psk:"+subnetCIDR, psk)

	rawRealityPriv := deriveDomainKey("wg-mesh-v1:tls-reality-priv:"+subnetCIDR, psk)
	rawRealityPriv[0] &= 248
	rawRealityPriv[31] &= 127
	rawRealityPriv[31] |= 64
	d.TLSRealityPriv = rawRealityPriv
	if pub, err := PublicKeyFromPrivate(rawRealityPriv); err == nil {
		d.TLSRealityPub = pub
	}
	sidFull := deriveDomainKey("wg-mesh-v1:tls-shortid:"+subnetCIDR, psk)
	copy(d.TLSShortID[:], sidFull[:8])
	d.TLSPaddingSeed = deriveDomainKey("wg-mesh-v1:tls-padding-seed:"+subnetCIDR, psk)
	return d
}

// RotatingInfoHash derives the current and previous time-windowed 20-byte discovery InfoHashes
// from the domain-separated InfoHashKey.
func (d DerivedNetworkKeys) RotatingInfoHash(now time.Time, window time.Duration) (cur [20]byte, prev [20]byte) {
	if window <= 0 {
		window = DefaultInfoHashRotationWindow
	}
	winSec := int64(window / time.Second)
	if winSec <= 0 {
		winSec = 1
	}
	epoch := now.UTC().Unix() / winSec
	cur = deriveEpochInfoHash(d.InfoHashKey, epoch)
	prev = deriveEpochInfoHash(d.InfoHashKey, epoch-1)
	return cur, prev
}

// ActiveInfoHashes returns the primary (current epoch) InfoHash and, during the symmetric
// pre-warm / grace overlap window around each rotation boundary, the secondary InfoHash
// (next epoch before rollover to pre-warm DHT/Tracker, or previous epoch after rollover for
// graceful drain and clock-skew tolerance).
func (d DerivedNetworkKeys) ActiveInfoHashes(now time.Time, window time.Duration, overlap time.Duration) (primary [20]byte, secondary [20]byte, hasSecondary bool) {
	if window <= 0 {
		window = DefaultInfoHashRotationWindow
	}
	winSec := int64(window / time.Second)
	if winSec <= 0 {
		winSec = 1
	}
	if overlap < 0 {
		overlap = 0
	}
	overlapSec := int64(overlap / time.Second)
	if overlapSec > winSec/2 {
		overlapSec = winSec / 2
	}
	unix := now.UTC().Unix()
	epoch := unix / winSec
	offset := unix % winSec
	if offset < 0 {
		offset += winSec
		epoch--
	}
	primary = deriveEpochInfoHash(d.InfoHashKey, epoch)
	if overlapSec > 0 {
		if offset >= winSec-overlapSec {
			// Pre-warm phase: announce & query next epoch before boundary rollover.
			secondary = deriveEpochInfoHash(d.InfoHashKey, epoch+1)
			hasSecondary = true
		} else if offset < overlapSec {
			// Grace/drain phase: keep announcing & querying previous epoch after boundary rollover.
			secondary = deriveEpochInfoHash(d.InfoHashKey, epoch-1)
			hasSecondary = true
		}
	}
	return primary, secondary, hasSecondary
}

// AcceptedInfoHashes returns [prev, cur, next] epoch InfoHashes so inbound DHT queries/announces
// remain seamlessly matched across clock skew and boundary transitions.
func (d DerivedNetworkKeys) AcceptedInfoHashes(now time.Time, window time.Duration) [3][20]byte {
	if window <= 0 {
		window = DefaultInfoHashRotationWindow
	}
	winSec := int64(window / time.Second)
	if winSec <= 0 {
		winSec = 1
	}
	epoch := now.UTC().Unix() / winSec
	return [3][20]byte{
		deriveEpochInfoHash(d.InfoHashKey, epoch-1),
		deriveEpochInfoHash(d.InfoHashKey, epoch),
		deriveEpochInfoHash(d.InfoHashKey, epoch+1),
	}
}

func deriveEpochInfoHash(key Key, epoch int64) [20]byte {
	var epBuf [8]byte
	binary.BigEndian.PutUint64(epBuf[:], uint64(epoch))
	h, _ := blake2s.New256(key[:])
	h.Write([]byte("wg-mesh-ih-epoch:"))
	h.Write(epBuf[:])
	sum := h.Sum(nil)
	var out [20]byte
	copy(out[:], sum[:20])
	return out
}

// ComputeMAC1 computes a 16-byte WireGuard-style BLAKE2s-128 keyed MAC over data.
func ComputeMAC1(mac1Key Key, data []byte) [16]byte {
	h, _ := blake2s.New256(mac1Key[:])
	h.Write(data)
	sum := h.Sum(nil)
	var mac [16]byte
	copy(mac[:], sum[:16])
	return mac
}

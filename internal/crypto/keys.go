package crypto

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/curve25519"
)

const KeySize = 32

// Key represents a 32-byte cryptographic key (Curve25519 private/public or symmetric PSK).
type Key [KeySize]byte

func (k Key) IsZero() bool {
	var zero Key
	return k == zero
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
	InfoHash       [20]byte // 20-byte BitTorrent DHT & Tracker info_hash
	MAC1Key        Key      // 32-byte key for WireGuard-style stateless MAC1 packet authentication
	NoisePSK       Key      // 32-byte PSK mixed into Noise_XXpsk0 handshake
	WGPresharedKey Key      // 32-byte WireGuard [Peer] PresharedKey for post-quantum data-plane security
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
	d.MAC1Key = deriveDomainKey("wg-mesh-v1:mac1-key:"+subnetCIDR, psk)
	d.NoisePSK = deriveDomainKey("wg-mesh-v1:noise-psk:"+subnetCIDR, psk)
	d.WGPresharedKey = deriveDomainKey("wg-mesh-v1:wg-data-psk:"+subnetCIDR, psk)
	return d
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

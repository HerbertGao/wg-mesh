package tlstransport

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	stdtls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"

	"github.com/vincent-163/wg-mesh/internal/crypto"
)

const (
	realityProtoVersion byte = 0x01

	// LaneRole identifies whether a REALITY-PSK TLS connection carries control frames or data-plane frames.
	LaneRoleCtrl byte = 0x01
	LaneRoleData byte = 0x02

	realityMaxClockSkew  = 120 * time.Second
	realityReplayTTL     = 5 * time.Minute
	realityReplayMaxSize = 16384
	maxClientHelloRecord = 16384

	realityAuthInfo = "wg-mesh-reality-v1"
	realityCertInfo = "wg-mesh-reality-cert-v1"
)

// Custom non-critical X.509 extension OID carrying HMAC-SHA256(certBindKey, leafPubKey)
// inside the TLS 1.3 encrypted Server Certificate message to prove server identity against MITM.
var realityCertBindOID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 163, 1}

var (
	ErrRealityAuthFailed = errors.New("reality server certificate binding verification failed")
	ErrRealityConfig     = errors.New("invalid reality tls configuration")
)

// ClientConfig configures a uTLS + REALITY-PSK outbound connection.
type ClientConfig struct {
	ServerAddr     string            // host:port of remote wg-mesh TLS listener
	ServerName     string            // SNI matching the server's REALITY target site (e.g. swdist.apple.com)
	ServerPub      crypto.Key        // Derived TLSRealityPub (from single PSK) or node-specific X25519 pubkey
	ShortID        [8]byte           // Derived 8-byte TLSShortID
	LaneRole       byte              // LaneRoleCtrl or LaneRoleData
	ClientHelloID  utls.ClientHelloID // Default: utls.HelloChrome_Auto (Chrome 133 with X25519MLKEM768 + GREASE ECH)
	DialTimeout    time.Duration
	PowerSave      bool // Use relaxed TCP keepalive idle (90s) to permit radio sleep
}

// ServerConfig configures an inbound REALITY-PSK listener with byte-exact transparent fallback.
type ServerConfig struct {
	ListenAddr   string       // e.g. ":443" or ":8443"
	DestAddr     string       // Real target site host:port for unauthenticated active probes (e.g. "swdist.apple.com:443")
	ServerName   string       // Expected/advertised SNI (defaults to host part of DestAddr)
	PrivateKeys  []crypto.Key // Accepted REALITY X25519 private keys (primary: derived TLSRealityPriv)
	ShortID      [8]byte      // Expected 8-byte TLSShortID
	FallbackDial time.Duration
	HandshakeTO  time.Duration
}

// AuthenticatedConn wraps an authenticated REALITY-PSK TLS 1.3 connection along with its metadata.
type AuthenticatedConn struct {
	net.Conn
	LaneRole   byte
	RemoteAddr net.Addr
	ServerName string
}

func deriveRealityKeys(sharedSecret, clientRandom []byte) (authKey [16]byte, certBindKey [32]byte, err error) {
	if len(clientRandom) < 32 {
		return authKey, certBindKey, errors.New("short client random")
	}
	r1 := hkdf.New(sha256.New, sharedSecret, clientRandom[:20], []byte(realityAuthInfo))
	if _, err = io.ReadFull(r1, authKey[:]); err != nil {
		return authKey, certBindKey, err
	}
	r2 := hkdf.New(sha256.New, sharedSecret, clientRandom[:20], []byte(realityCertInfo))
	if _, err = io.ReadFull(r2, certBindKey[:]); err != nil {
		return authKey, certBindKey, err
	}
	return authKey, certBindKey, nil
}

func computeCertBindMAC(certBindKey [32]byte, spki []byte) []byte {
	mac := hmac.New(sha256.New, certBindKey[:])
	mac.Write(spki)
	return mac.Sum(nil)
}

func zeroSessionIDInHandshake(raw []byte) ([]byte, error) {
	// TLS Handshake ClientHello layout:
	// [0]     = 0x01 (HandshakeType ClientHello)
	// [1..3]  = 24-bit length
	// [4..5]  = legacy_version (0x03 0x03)
	// [6..37] = random (32 bytes)
	// [38]    = legacy_session_id length (must be 32 for TLS 1.3 Chrome)
	// [39..70]= legacy_session_id (32 bytes)
	if len(raw) < 71 || raw[0] != 0x01 || raw[38] != 32 {
		return nil, fmt.Errorf("unexpected ClientHello layout (len=%d type=%#x sidLen=%d)", len(raw), safeByte(raw, 0), safeByte(raw, 38))
	}
	aad := make([]byte, len(raw))
	copy(aad, raw)
	for i := 39; i < 71; i++ {
		aad[i] = 0
	}
	return aad, nil
}

func safeByte(b []byte, idx int) byte {
	if idx < len(b) {
		return b[idx]
	}
	return 0
}

// extractClientEphemeralX25519Key retrieves the client's ephemeral X25519 private key from a built uTLS state.
func extractClientEphemeralX25519Key(uconn *utls.UConn) (*ecdh.PrivateKey, error) {
	ks := uconn.HandshakeState.State13.KeyShareKeys
	if ks != nil {
		if ks.Ecdhe != nil && ks.Ecdhe.Curve() == ecdh.X25519() {
			return ks.Ecdhe, nil
		}
		if ks.MlkemEcdhe != nil && ks.MlkemEcdhe.Curve() == ecdh.X25519() {
			return ks.MlkemEcdhe, nil
		}
	}
	if uconn.HandshakeState.State13.EcdheKey != nil && uconn.HandshakeState.State13.EcdheKey.Curve() == ecdh.X25519() {
		return uconn.HandshakeState.State13.EcdheKey, nil
	}
	return nil, errors.New("uTLS ClientHello did not generate an X25519 key share")
}

// extractClientHelloX25519Pub extracts the matching 32-byte X25519 ephemeral public key from a parsed ClientHello.
func extractClientHelloX25519Pub(ch *utls.PubClientHelloMsg) ([]byte, error) {
	// Prefer standalone X25519 KeyShare (32 bytes), matching extractClientEphemeralX25519Key's preference for ks.Ecdhe.
	for _, ks := range ch.KeyShares {
		if ks.Group == utls.X25519 && len(ks.Data) == 32 {
			return ks.Data, nil
		}
	}
	// Fallback to X25519MLKEM768 hybrid KeyShare (1184B ML-KEM-768 EK || 32B X25519 pubkey = 1216B).
	for _, ks := range ch.KeyShares {
		if ks.Group == utls.X25519MLKEM768 && len(ks.Data) == 1216 {
			return ks.Data[1184:1216], nil
		}
	}
	return nil, errors.New("no X25519 key share in ClientHello")
}

// DialREALITY dials a remote wg-mesh REALITY-PSK server using a real browser uTLS fingerprint
// (Chrome 133 with X25519MLKEM768 + GREASE ECH + h2 ALPN by default) and embeds an IND-CPA
// AES-128-GCM authentication token inside the 32-byte TLS 1.3 ClientHello.SessionId.
func DialREALITY(ctx context.Context, cfg ClientConfig) (*AuthenticatedConn, error) {
	if cfg.ServerAddr == "" || cfg.ServerPub.IsZero() {
		return nil, ErrRealityConfig
	}
	sni := cfg.ServerName
	if sni == "" {
		host, _, err := net.SplitHostPort(cfg.ServerAddr)
		if err == nil {
			sni = host
		}
	}
	helloID := cfg.ClientHelloID
	if helloID.Client == "" {
		helloID = utls.HelloChrome_Auto
	}
	role := cfg.LaneRole
	if role == 0 {
		role = LaneRoleCtrl
	}
	timeout := cfg.DialTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	rawConn, err := dialer.DialContext(ctx, "tcp", cfg.ServerAddr)
	if err != nil {
		return nil, err
	}
	tuneTCPConnMode(rawConn, cfg.PowerSave)

	var expectedCertBindKey [32]byte
	var certBindReady atomic.Bool

	uCfg := &utls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true, // REALITY authenticates via certBindKey HMAC in VerifyPeerCertificate
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if !certBindReady.Load() || len(rawCerts) == 0 {
				return ErrRealityAuthFailed
			}
			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return ErrRealityAuthFailed
			}
			expectedMAC := computeCertBindMAC(expectedCertBindKey, cert.RawSubjectPublicKeyInfo)
			for _, ext := range cert.Extensions {
				if ext.Id.Equal(realityCertBindOID) {
					if hmac.Equal(ext.Value, expectedMAC) {
						return nil
					}
					return ErrRealityAuthFailed
				}
			}
			return ErrRealityAuthFailed
		},
	}

	uconn := utls.UClient(rawConn, uCfg, helloID)
	if err := uconn.BuildHandshakeState(); err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("utls BuildHandshakeState: %w", err)
	}

	ephPriv, err := extractClientEphemeralX25519Key(uconn)
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	srvECDHPub, err := ecdh.X25519().NewPublicKey(cfg.ServerPub[:])
	if err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("invalid reality server pubkey: %w", err)
	}
	shared, err := ephPriv.ECDH(srvECDHPub)
	if err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("reality ecdh: %w", err)
	}

	hello := uconn.HandshakeState.Hello
	if len(hello.Random) < 32 {
		_ = rawConn.Close()
		return nil, errors.New("short uTLS ClientHello.Random")
	}
	authKey, certBindKey, err := deriveRealityKeys(shared, hello.Random)
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	expectedCertBindKey = certBindKey
	certBindReady.Store(true)

	// Build 16-byte plaintext auth payload:
	// [0]=ver(0x01) [1]=role [2..3]=rand [4..7]=unixTS BE [8..15]=shortID
	var pt [16]byte
	pt[0] = realityProtoVersion
	pt[1] = role
	_, _ = rand.Read(pt[2:4])
	binary.BigEndian.PutUint32(pt[4:8], uint32(time.Now().Unix()))
	copy(pt[8:16], cfg.ShortID[:])

	aad, err := zeroSessionIDInHandshake(hello.Raw)
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	block, err := aes.NewCipher(authKey[:])
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	sessionID := gcm.Seal(nil, hello.Random[20:32], pt[:], aad)
	if len(sessionID) != 32 {
		_ = rawConn.Close()
		return nil, errors.New("unexpected sealed session id length")
	}

	// Patch the 32-byte SessionId in place inside both Hello.SessionId and Hello.Raw
	// WITHOUT re-marshaling (preserving every single Chrome extension, order, GREASE, and ML-KEM key share).
	hello.SessionId = sessionID
	copy(hello.Raw[39:71], sessionID)

	hsCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := uconn.HandshakeContext(hsCtx); err != nil {
		_ = rawConn.Close()
		return nil, err
	}

	return &AuthenticatedConn{
		Conn:       uconn,
		LaneRole:   role,
		RemoteAddr: rawConn.RemoteAddr(),
		ServerName: sni,
	}, nil
}

// RealityListener accepts inbound TCP connections, authenticates REALITY-PSK ClientHello.SessionId,
// completes a TLS 1.3 handshake for authorized wg-mesh peers, and transparently proxies ALL
// unauthenticated/replayed/malformed connections byte-for-byte to the configured real target site.
type RealityListener struct {
	cfg    ServerConfig
	ln     net.Listener
	ctx    context.Context
	cancel context.CancelFunc

	acceptCh chan *AuthenticatedConn
	closeCh  chan struct{}
	closeOne sync.Once

	replayMu   sync.Mutex
	seenReplay map[[32]byte]time.Time

	AcceptedConns atomic.Uint64
	FallbackConns atomic.Uint64
	ReplayFallbacks atomic.Uint64
}

func ListenREALITY(cfg ServerConfig) (*RealityListener, error) {
	if cfg.ListenAddr == "" || cfg.DestAddr == "" || len(cfg.PrivateKeys) == 0 {
		return nil, ErrRealityConfig
	}
	if cfg.ServerName == "" {
		host, _, err := net.SplitHostPort(cfg.DestAddr)
		if err != nil || host == "" {
			return nil, fmt.Errorf("%w: invalid dest addr %q", ErrRealityConfig, cfg.DestAddr)
		}
		cfg.ServerName = host
	}
	if cfg.FallbackDial <= 0 {
		cfg.FallbackDial = 5 * time.Second
	}
	if cfg.HandshakeTO <= 0 {
		cfg.HandshakeTO = 10 * time.Second
	}

	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	rl := &RealityListener{
		cfg:        cfg,
		ln:         ln,
		ctx:        ctx,
		cancel:     cancel,
		acceptCh:   make(chan *AuthenticatedConn, 128),
		closeCh:    make(chan struct{}),
		seenReplay: make(map[[32]byte]time.Time),
	}
	go rl.acceptLoop()
	return rl, nil
}

func (rl *RealityListener) Addr() net.Addr {
	return rl.ln.Addr()
}

func (rl *RealityListener) Accept(ctx context.Context) (*AuthenticatedConn, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-rl.closeCh:
		return nil, net.ErrClosed
	case c := <-rl.acceptCh:
		return c, nil
	}
}

func (rl *RealityListener) Close() error {
	var err error
	rl.closeOne.Do(func() {
		rl.cancel()
		close(rl.closeCh)
		err = rl.ln.Close()
	})
	return err
}

func (rl *RealityListener) acceptLoop() {
	for {
		rawConn, err := rl.ln.Accept()
		if err != nil {
			select {
			case <-rl.closeCh:
				return
			default:
				continue
			}
		}
		go rl.handleConn(rawConn)
	}
}

// replayConn replays prefetched bytes before reading from the underlying net.Conn.
type replayConn struct {
	net.Conn
	r io.Reader
}

func (c *replayConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

// readFirstTLSRecord reads the first TLS record (header + body) from conn with a strict size cap,
// returning both the raw bytes (for lossless fallback replay) and the handshake payload if it is a
// TLS ClientHello record.
func readFirstTLSRecord(conn net.Conn, timeout time.Duration) (rawBytes []byte, handshakeBody []byte, ok bool) {
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	br := bufio.NewReaderSize(conn, 2048)
	var recHdr [5]byte
	n, err := io.ReadFull(br, recHdr[:])
	if n > 0 {
		rawBytes = append(rawBytes, recHdr[:n]...)
	}
	if err != nil || n < 5 {
		return rawBytes, nil, false
	}
	// TLS record type 0x16 (Handshake), legacy version 0x03 0x01..0x03
	if recHdr[0] != 0x16 || recHdr[1] != 0x03 || recHdr[2] > 0x04 {
		return rawBytes, nil, false
	}
	recLen := int(binary.BigEndian.Uint16(recHdr[3:5]))
	if recLen < 42 || recLen > maxClientHelloRecord {
		return rawBytes, nil, false
	}
	body := make([]byte, recLen)
	n2, err := io.ReadFull(br, body)
	if n2 > 0 {
		rawBytes = append(rawBytes, body[:n2]...)
	}
	if err != nil || n2 < recLen {
		return rawBytes, nil, false
	}
	if body[0] != 0x01 { // HandshakeType ClientHello
		return rawBytes, nil, false
	}
	hsLen := int(body[1])<<16 | int(body[2])<<8 | int(body[3])
	if hsLen+4 > recLen {
		// Fragmented ClientHello across multiple TLS records: read remaining records up to cap.
		hsBuf := make([]byte, 0, hsLen+4)
		hsBuf = append(hsBuf, body...)
		for len(hsBuf) < hsLen+4 && len(rawBytes) < maxClientHelloRecord*2 {
			var nextHdr [5]byte
			rn, rerr := io.ReadFull(br, nextHdr[:])
			if rn > 0 {
				rawBytes = append(rawBytes, nextHdr[:rn]...)
			}
			if rerr != nil || rn < 5 || nextHdr[0] != 0x16 {
				return rawBytes, nil, false
			}
			nLen := int(binary.BigEndian.Uint16(nextHdr[3:5]))
			if nLen == 0 || len(rawBytes)+nLen > maxClientHelloRecord*2 {
				return rawBytes, nil, false
			}
			frag := make([]byte, nLen)
			fn, ferr := io.ReadFull(br, frag)
			if fn > 0 {
				rawBytes = append(rawBytes, frag[:fn]...)
				hsBuf = append(hsBuf, frag[:fn]...)
			}
			if ferr != nil || fn < nLen {
				return rawBytes, nil, false
			}
		}
		if len(hsBuf) < hsLen+4 {
			return rawBytes, nil, false
		}
		return rawBytes, hsBuf[:hsLen+4], true
	}
	return rawBytes, body[:hsLen+4], true
}

func (rl *RealityListener) checkAndRecordReplay(sid [32]byte) bool {
	now := time.Now()
	rl.replayMu.Lock()
	defer rl.replayMu.Unlock()
	if _, dup := rl.seenReplay[sid]; dup {
		return false
	}
	if len(rl.seenReplay) >= realityReplayMaxSize {
		for k, ts := range rl.seenReplay {
			if now.Sub(ts) > realityReplayTTL {
				delete(rl.seenReplay, k)
			}
		}
		if len(rl.seenReplay) >= realityReplayMaxSize {
			for k := range rl.seenReplay {
				delete(rl.seenReplay, k)
				break
			}
		}
	}
	rl.seenReplay[sid] = now
	return true
}

func (rl *RealityListener) verifyClientHello(hsBody []byte) (laneRole byte, certBindKey [32]byte, sni string, isReplay bool, ok bool) {
	ch := utls.UnmarshalClientHello(hsBody)
	if ch == nil || len(ch.Random) < 32 || len(ch.SessionId) != 32 {
		return 0, certBindKey, "", false, false
	}
	cliPub, err := extractClientHelloX25519Pub(ch)
	if err != nil {
		return 0, certBindKey, "", false, false
	}
	aad, err := zeroSessionIDInHandshake(hsBody)
	if err != nil {
		return 0, certBindKey, "", false, false
	}

	nowUnix := time.Now().Unix()
	for _, priv := range rl.cfg.PrivateKeys {
		if priv.IsZero() {
			continue
		}
		shared, err := curve25519.X25519(priv[:], cliPub)
		if err != nil {
			continue
		}
		authKey, bindKey, err := deriveRealityKeys(shared, ch.Random)
		if err != nil {
			continue
		}
		block, err := aes.NewCipher(authKey[:])
		if err != nil {
			continue
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			continue
		}
		pt, err := gcm.Open(nil, ch.Random[20:32], ch.SessionId, aad)
		if err != nil || len(pt) != 16 {
			continue
		}
		if pt[0] != realityProtoVersion {
			continue
		}
		if !hmac.Equal(pt[8:16], rl.cfg.ShortID[:]) {
			continue
		}
		ts := int64(binary.BigEndian.Uint32(pt[4:8]))
		skew := nowUnix - ts
		if skew < 0 {
			skew = -skew
		}
		if time.Duration(skew)*time.Second > realityMaxClockSkew {
			return 0, certBindKey, "", true, false
		}
		var sidArr [32]byte
		copy(sidArr[:], ch.SessionId)
		if !rl.checkAndRecordReplay(sidArr) {
			return 0, certBindKey, "", true, false
		}
		role := pt[1]
		if role != LaneRoleCtrl && role != LaneRoleData {
			role = LaneRoleCtrl
		}
		sni = ch.ServerName
		if sni == "" {
			sni = rl.cfg.ServerName
		}
		return role, bindKey, sni, false, true
	}
	return 0, certBindKey, "", false, false
}

func generateEphemeralBoundCert(sni string, certBindKey [32]byte) (stdtls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return stdtls.Certificate{}, err
	}
	spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return stdtls.Certificate{}, err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, _ := rand.Int(rand.Reader, serialLimit)
	if serial == nil {
		serial = big.NewInt(1)
	}
	now := time.Now().UTC()
	bindMAC := computeCertBindMAC(certBindKey, spki)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: sni,
		},
		DNSNames:              []string{sni},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(90 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		ExtraExtensions: []pkix.Extension{
			{
				Id:       realityCertBindOID,
				Critical: false,
				Value:    bindMAC,
			},
		},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return stdtls.Certificate{}, err
	}
	return stdtls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}, nil
}

func (rl *RealityListener) handleConn(rawConn net.Conn) {
	tuneTCPConn(rawConn)
	prefetched, hsBody, isCH := readFirstTLSRecord(rawConn, rl.cfg.HandshakeTO)
	if !isCH {
		rl.FallbackConns.Add(1)
		rl.proxyFallback(rawConn, prefetched)
		return
	}

	role, certBindKey, sni, isReplay, ok := rl.verifyClientHello(hsBody)
	if !ok {
		rl.FallbackConns.Add(1)
		if isReplay {
			rl.ReplayFallbacks.Add(1)
		}
		// Never reset or drop: transparently forward exact raw bytes to real target site!
		rl.proxyFallback(rawConn, prefetched)
		return
	}

	cert, err := generateEphemeralBoundCert(sni, certBindKey)
	if err != nil {
		_ = rawConn.Close()
		return
	}

	rc := &replayConn{
		Conn: rawConn,
		r:    io.MultiReader(bytes.NewReader(prefetched), rawConn),
	}
	tlsCfg := &stdtls.Config{
		MinVersion:   stdtls.VersionTLS13,
		MaxVersion:   stdtls.VersionTLS13,
		Certificates: []stdtls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
	}
	srvConn := stdtls.Server(rc, tlsCfg)
	hsCtx, cancel := context.WithTimeout(rl.ctx, rl.cfg.HandshakeTO)
	err = srvConn.HandshakeContext(hsCtx)
	cancel()
	if err != nil {
		_ = rawConn.Close()
		return
	}

	rl.AcceptedConns.Add(1)
	ac := &AuthenticatedConn{
		Conn:       srvConn,
		LaneRole:   role,
		RemoteAddr: rawConn.RemoteAddr(),
		ServerName: sni,
	}
	select {
	case rl.acceptCh <- ac:
	case <-rl.closeCh:
		_ = ac.Close()
	}
}

// proxyFallback transparently forwards raw client bytes + bidirectional stream to the real target
// site (rl.cfg.DestAddr) so active probes observe the exact certificate, ALPN, and HTTP/2 responses
// of the real destination website.
func (rl *RealityListener) proxyFallback(clientConn net.Conn, prefetched []byte) {
	defer clientConn.Close()
	destConn, err := net.DialTimeout("tcp", rl.cfg.DestAddr, rl.cfg.FallbackDial)
	if err != nil {
		return
	}
	defer destConn.Close()

	if len(prefetched) > 0 {
		_ = destConn.SetWriteDeadline(time.Now().Add(rl.cfg.FallbackDial))
		if _, err := destConn.Write(prefetched); err != nil {
			return
		}
		_ = destConn.SetWriteDeadline(time.Time{})
	}

	var wg sync.WaitGroup
	wg.Add(2)
	copyHalf := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if tc, ok := dst.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}
	go copyHalf(destConn, clientConn)
	go copyHalf(clientConn, destConn)
	wg.Wait()
}

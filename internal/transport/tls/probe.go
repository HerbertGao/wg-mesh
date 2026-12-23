package tlstransport

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"time"

	utls "github.com/refraction-networking/utls"
)

// ProbeResult summarizes a REALITY destination site health check using a real uTLS Chrome fingerprint.
type ProbeResult struct {
	DestAddr          string        `json:"dest_addr"`
	ServerName        string        `json:"server_name"`
	TCPConnectRTT     time.Duration `json:"tcp_connect_rtt_ns"`
	TLSHandshakeRTT   time.Duration `json:"tls_handshake_rtt_ns"`
	TLSVersion        string        `json:"tls_version"`
	CipherSuite       string        `json:"cipher_suite"`
	ALPN              string        `json:"alpn"`
	NegotiatedCurve   string        `json:"negotiated_curve,omitempty"`
	CertSubject       string        `json:"cert_subject,omitempty"`
	CertIssuer        string        `json:"cert_issuer,omitempty"`
	CertChainLen      int           `json:"cert_chain_len"`
	CertNotAfter      time.Time     `json:"cert_not_after,omitempty"`
	SupportsTLS13     bool          `json:"supports_tls13"`
	SupportsH2        bool          `json:"supports_h2"`
	SuitableForReality bool         `json:"suitable_for_reality"`
	Verdict           string        `json:"verdict"`
	Notes             []string      `json:"notes,omitempty"`
}

// ProbeDest tests whether destAddr (host:port, default :443) is a high-quality REALITY fallback target
// from the current host (checks low RTT, TLS 1.3, h2 ALPN, valid public cert chain, and Chrome uTLS compat).
func ProbeDest(ctx context.Context, destAddr, sni string) (*ProbeResult, error) {
	host, port, err := net.SplitHostPort(destAddr)
	if err != nil {
		host = destAddr
		port = "443"
		destAddr = net.JoinHostPort(host, port)
	}
	if sni == "" {
		sni = host
	}

	res := &ProbeResult{
		DestAddr:   destAddr,
		ServerName: sni,
	}

	t0 := time.Now()
	dialer := &net.Dialer{Timeout: 8 * time.Second}
	rawConn, err := dialer.DialContext(ctx, "tcp", destAddr)
	if err != nil {
		return nil, fmt.Errorf("tcp dial %s: %w", destAddr, err)
	}
	defer rawConn.Close()
	res.TCPConnectRTT = time.Since(t0)

	t1 := time.Now()
	uconn := utls.UClient(rawConn, &utls.Config{
		ServerName: sni,
	}, utls.HelloChrome_Auto)
	hsCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if err := uconn.HandshakeContext(hsCtx); err != nil {
		return nil, fmt.Errorf("tls handshake %s (sni=%s): %w", destAddr, sni, err)
	}
	res.TLSHandshakeRTT = time.Since(t1)

	cs := uconn.ConnectionState()
	res.TLSVersion = tls.VersionName(cs.Version)
	res.CipherSuite = tls.CipherSuiteName(cs.CipherSuite)
	res.ALPN = cs.NegotiatedProtocol
	res.SupportsTLS13 = cs.Version == tls.VersionTLS13
	res.SupportsH2 = cs.NegotiatedProtocol == "h2"
	res.CertChainLen = len(cs.PeerCertificates)
	if len(cs.PeerCertificates) > 0 {
		leaf := cs.PeerCertificates[0]
		res.CertSubject = leaf.Subject.CommonName
		if res.CertSubject == "" && len(leaf.DNSNames) > 0 {
			res.CertSubject = leaf.DNSNames[0]
		}
		res.CertIssuer = leaf.Issuer.CommonName
		res.CertNotAfter = leaf.NotAfter
	}

	if uconn.HandshakeState.ServerHello != nil && uconn.HandshakeState.ServerHello.ServerShare.Group != 0 {
		res.NegotiatedCurve = uconn.HandshakeState.ServerHello.ServerShare.Group.String()
	}

	suitable := true
	if !res.SupportsTLS13 {
		suitable = false
		res.Notes = append(res.Notes, "server did not negotiate TLS 1.3")
	}
	if !res.SupportsH2 {
		res.Notes = append(res.Notes, fmt.Sprintf("ALPN negotiated %q instead of h2 (still usable, h2 preferred)", res.ALPN))
	}
	if res.TCPConnectRTT > 50*time.Millisecond {
		res.Notes = append(res.Notes, fmt.Sprintf("high TCP RTT %v (>50ms); prefer a closer regional site (<20ms)", res.TCPConnectRTT.Round(time.Millisecond)))
	}
	if res.NegotiatedCurve == "X25519MLKEM768" {
		res.Notes = append(res.Notes, "supports post-quantum X25519MLKEM768 key exchange (ideal Chrome 133+ match)")
	}

	res.SuitableForReality = suitable
	switch {
	case !suitable:
		res.Verdict = "FAIL"
	case res.SupportsH2 && res.TCPConnectRTT <= 30*time.Millisecond:
		res.Verdict = "EXCELLENT"
	case res.SupportsH2:
		res.Verdict = "GOOD"
	default:
		res.Verdict = "WARN"
	}
	return res, nil
}

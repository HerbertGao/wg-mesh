package discovery

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

// DefaultTrackers provides public BitTorrent UDP (BEP 15) and HTTPS (BEP 3) trackers
// (no plaintext http:// trackers by default to reduce passive metadata leakage).
var DefaultTrackers = []string{
	"udp://tracker.opentrackr.org:1337/announce",
	"udp://open.stealth.si:80/announce",
	"udp://tracker.torrent.eu.org:451/announce",
	"udp://open.demonii.com:1337/announce",
	"udp://tracker-udp.gbitt.info:80/announce",
	"https://tracker.tamersunion.org:443/announce",
}

const trackerUserAgent = "Transmission/4.0.5"

// TrackerClient announces to UDP (BEP 15) and HTTPS/HTTP (BEP 3) BitTorrent trackers.
type TrackerClient struct {
	infoHash     [20]byte
	infoHashFn   InfoHashProvider
	peerID       [20]byte
	announcePort uint16
	trackers     []string
	onPeer       PeerCallback
	httpClient   *http.Client

	mu             sync.Mutex
	healthyFn      func() bool
	okCount        int
	discoveredCnt  int
	lastAnnounce   time.Time
	trackerHealthy map[string]bool
}

func NewTrackerClient(infoHash [20]byte, announcePort uint16, trackers []string, onPeer PeerCallback) *TrackerClient {
	if len(trackers) == 0 {
		trackers = DefaultTrackers
	}
	c := &TrackerClient{
		infoHash:     infoHash,
		announcePort: announcePort,
		trackers:     trackers,
		onPeer:       onPeer,
		httpClient: &http.Client{
			Timeout:   6 * time.Second,
			Transport: &http.Transport{Proxy: nil}, // Always announce directly so tracker sees real UDP egress IP
		},
		trackerHealthy: make(map[string]bool),
	}
	// Use a standard, non-fingerprinting BitTorrent client peer_id format with cryptographic randomness.
	copy(c.peerID[:], "-TR4050-")
	const alphaNum = "0123456789abcdefghijklmnopqrstuvwxyz"
	var rnd [12]byte
	_, _ = rand.Read(rnd[:])
	for i := 0; i < 12; i++ {
		c.peerID[8+i] = alphaNum[int(rnd[i])%len(alphaNum)]
	}
	return c
}

// SetInfoHashProvider configures dynamic time-window InfoHash rotation (current + previous window).
func (c *TrackerClient) SetInfoHashProvider(fn InfoHashProvider) {
	c.mu.Lock()
	c.infoHashFn = fn
	c.mu.Unlock()
}

// SetAnnouncePort updates the UDP control port announced to BitTorrent trackers
// (e.g., after an automatic NAT conntrack blackhole socket rebind).
func (c *TrackerClient) SetAnnouncePort(port uint16) {
	if port == 0 {
		return
	}
	c.mu.Lock()
	c.announcePort = port
	c.mu.Unlock()
}

func (c *TrackerClient) currentAnnouncePort() uint16 {
	c.mu.Lock()
	p := c.announcePort
	c.mu.Unlock()
	return p
}

func (c *TrackerClient) currentInfoHashWindow() InfoHashWindow {
	c.mu.Lock()
	fn := c.infoHashFn
	staticIH := c.infoHash
	c.mu.Unlock()
	if fn != nil {
		return fn()
	}
	return InfoHashWindow{
		Primary:  staticIH,
		Accepted: [][20]byte{staticIH},
	}
}

func (c *TrackerClient) Stats() (healthy int, total int, discovered int, lastAnnounce time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.okCount, len(c.trackers), c.discoveredCnt, c.lastAnnounce
}

// SetHealthyCheck registers an optional callback indicating all known mesh peers are healthy.
// When true (and outside InfoHash rotation overlap), tracker polling relaxes from 60s to 5m.
func (c *TrackerClient) SetHealthyCheck(fn func() bool) {
	c.mu.Lock()
	c.healthyFn = fn
	c.mu.Unlock()
}

func (c *TrackerClient) isMeshHealthy() bool {
	c.mu.Lock()
	fn := c.healthyFn
	c.mu.Unlock()
	return fn != nil && fn()
}

func (c *TrackerClient) Run(ctx context.Context) {
	// Immediate announce on startup, then adaptive 60s (degraded/rollover) or 5m (healthy mesh).
	c.AnnounceAll(ctx)
	lastRun := time.Now()
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			w := c.currentInfoHashWindow()
			intv := 60 * time.Second
			if !w.HasSecondary && c.isMeshHealthy() {
				intv = 5 * time.Minute
			}
			if time.Since(lastRun) >= intv {
				c.AnnounceAll(ctx)
				lastRun = time.Now()
			}
		}
	}
}

func (c *TrackerClient) AnnounceAll(ctx context.Context) {
	w := c.currentInfoHashWindow()
	c.announceAllForHash(ctx, w.Primary, true)
	// During symmetric pre-warm (before boundary) and grace (after boundary) overlap windows,
	// dual-announce BOTH Primary and Secondary InfoHashes for zero-gap rollover across clock skew.
	if w.HasSecondary && w.Secondary != w.Primary {
		c.announceAllForHash(ctx, w.Secondary, false)
	}
}

func (c *TrackerClient) announceAllForHash(ctx context.Context, ih [20]byte, updateStats bool) {
	var wg sync.WaitGroup
	var localMu sync.Mutex
	okCnt := 0
	foundCnt := 0

	for _, tr := range c.trackers {
		wg.Add(1)
		go func(rawURL string) {
			defer wg.Done()
			peers, err := c.announceOne(ctx, rawURL, ih)
			if len(peers) > 50 {
				peers = peers[:50]
			}
			c.mu.Lock()
			if updateStats {
				c.trackerHealthy[rawURL] = (err == nil)
			}
			c.mu.Unlock()

			if err == nil {
				localMu.Lock()
				okCnt++
				foundCnt += len(peers)
				localMu.Unlock()
			}
			for _, ap := range peers {
				if c.onPeer != nil {
					c.onPeer(ap, "tracker:"+rawURL)
				}
			}
		}(tr)
	}
	wg.Wait()

	if updateStats {
		c.mu.Lock()
		c.okCount = okCnt
		c.discoveredCnt += foundCnt
		c.lastAnnounce = time.Now()
		c.mu.Unlock()
		if okCnt > 0 {
			log.Printf("[tracker] info_hash=%x healthy=%d/%d peers_returned=%d", ih[:6], okCnt, len(c.trackers), foundCnt)
		}
	}
}

func (c *TrackerClient) announceOne(ctx context.Context, rawURL string, ih [20]byte) ([]netip.AddrPort, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	switch strings.ToLower(u.Scheme) {
	case "udp":
		return c.announceUDP(ctx, u.Host, ih)
	case "http", "https":
		return c.announceHTTP(ctx, rawURL, ih)
	default:
		return nil, fmt.Errorf("unsupported tracker scheme: %s", u.Scheme)
	}
}

// announceUDP implements BEP 15 BitTorrent UDP Tracker protocol (connect + announce).
func (c *TrackerClient) announceUDP(ctx context.Context, hostPort string, ih [20]byte) ([]netip.AddrPort, error) {
	var dialer net.Dialer
	dialer.Timeout = 4 * time.Second
	conn, err := dialer.DialContext(ctx, "udp4", hostPort)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	// Step 1: Connect request (16 bytes)
	var rnd [4]byte
	_, _ = rand.Read(rnd[:])
	txID := binary.BigEndian.Uint32(rnd[:])

	var connReq [16]byte
	binary.BigEndian.PutUint64(connReq[0:8], 0x41727101980) // BEP 15 magic constant
	binary.BigEndian.PutUint32(connReq[8:12], 0)            // action = connect
	binary.BigEndian.PutUint32(connReq[12:16], txID)
	if _, err := conn.Write(connReq[:]); err != nil {
		return nil, err
	}

	var connResp [16]byte
	n, err := conn.Read(connResp[:])
	if err != nil || n < 16 {
		return nil, fmt.Errorf("udp tracker connect read: %w", err)
	}
	if binary.BigEndian.Uint32(connResp[0:4]) != 0 || binary.BigEndian.Uint32(connResp[4:8]) != txID {
		return nil, fmt.Errorf("udp tracker connect mismatch")
	}
	connID := binary.BigEndian.Uint64(connResp[8:16])

	// Step 2: Announce request (98 bytes)
	_, _ = rand.Read(rnd[:])
	txID2 := binary.BigEndian.Uint32(rnd[:])
	var keyBytes [4]byte
	_, _ = rand.Read(keyBytes[:])

	var annReq [98]byte
	binary.BigEndian.PutUint64(annReq[0:8], connID)
	binary.BigEndian.PutUint32(annReq[8:12], 1) // action = announce
	binary.BigEndian.PutUint32(annReq[12:16], txID2)
	copy(annReq[16:36], ih[:])
	copy(annReq[36:56], c.peerID[:])
	// downloaded(56..64)=0, left(64..72)=0, uploaded(72..80)=0, event(80..84)=0, ip(84..88)=0
	copy(annReq[88:92], keyBytes[:])
	binary.BigEndian.PutUint32(annReq[92:96], 50) // num_want = 50
	binary.BigEndian.PutUint16(annReq[96:98], c.currentAnnouncePort())

	if _, err := conn.Write(annReq[:]); err != nil {
		return nil, err
	}

	buf := make([]byte, 4096)
	n, err = conn.Read(buf)
	if err != nil || n < 20 {
		return nil, fmt.Errorf("udp tracker announce read: %w", err)
	}
	if binary.BigEndian.Uint32(buf[0:4]) != 1 || binary.BigEndian.Uint32(buf[4:8]) != txID2 {
		return nil, fmt.Errorf("udp tracker announce mismatch")
	}
	return parseCompactPeers4(buf[20:n]), nil
}

// announceHTTP implements BEP 3 HTTPS/HTTP BitTorrent Tracker announce.
func (c *TrackerClient) announceHTTP(ctx context.Context, rawURL string, ih [20]byte) ([]netip.AddrPort, error) {
	sep := "?"
	if strings.Contains(rawURL, "?") {
		sep = "&"
	}
	fullURL := fmt.Sprintf("%s%sinfo_hash=%s&peer_id=%s&port=%d&uploaded=0&downloaded=0&left=0&compact=1&numwant=50",
		rawURL, sep,
		percentEncodeRaw(ih[:]),
		percentEncodeRaw(c.peerID[:]),
		c.currentAnnouncePort(),
	)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", trackerUserAgent)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("http tracker status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return nil, err
	}
	val, err := BencodeDecode(body)
	if err != nil {
		return nil, err
	}
	dict, ok := val.(map[string]any)
	if !ok {
		return nil, ErrInvalidBencode
	}
	if fail, ok := dict["failure reason"].([]byte); ok {
		return nil, fmt.Errorf("tracker failure: %s", string(fail))
	}
	peersField, exists := dict["peers"]
	if !exists {
		return nil, nil
	}
	switch p := peersField.(type) {
	case []byte:
		return parseCompactPeers4(p), nil
	case []any:
		var out []netip.AddrPort
		for _, item := range p {
			if len(out) >= 50 {
				break
			}
			pm, ok := item.(map[string]any)
			if !ok {
				continue
			}
			ipBytes, _ := pm["ip"].([]byte)
			portInt, _ := pm["port"].(int64)
			ip, err := netip.ParseAddr(string(ipBytes))
			if err != nil || portInt <= 0 || portInt > 65535 {
				continue
			}
			out = append(out, netip.AddrPortFrom(ip.Unmap(), uint16(portInt)))
		}
		return out, nil
	default:
		return nil, nil
	}
}

func percentEncodeRaw(b []byte) string {
	var sb strings.Builder
	sb.Grow(len(b) * 3)
	for _, c := range b {
		fmt.Fprintf(&sb, "%%%02X", c)
	}
	return sb.String()
}

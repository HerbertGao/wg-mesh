package discovery

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"net/netip"
	"sort"
	"sync"
	"time"
)

const (
	maxDHTKnownNodes       = 512
	maxDHTTokens           = 512
	maxDHTLocalPeers       = 512
	maxDHTPendingQueries   = 256
	maxDHTGetPeersValues   = 50
	maxDHTResponsePeers    = 50
	maxDHTResponseNodes    = 32
	dhtTokenRotateInterval = 5 * time.Minute
)

// DefaultDHTBootstrap contains well-known global BitTorrent Mainline DHT (BEP 5) bootstrap nodes.
var DefaultDHTBootstrap = []string{
	"router.bittorrent.com:6881",
	"router.utorrent.com:6881",
	"dht.transmissionbt.com:6881",
	"dht.libtorrent.org:25401",
	"dht.aelitis.com:6881",
}

// PeerCallback is invoked whenever a discovery mechanism finds a candidate peer endpoint.
type PeerCallback func(addr netip.AddrPort, source string)

// InfoHashWindow describes the active rotating discovery InfoHashes for seamless rollover:
//   - Primary is always queried and announced.
//   - Secondary (when HasSecondary is true) is BOTH queried and announced during the symmetric
//     pre-warm (before boundary) and grace (after boundary) overlap window so the next swarm is
//     already warm before rollover and clock-skewed nodes never lose discovery.
//   - Accepted lists all InfoHashes accepted on inbound DHT queries/announces (e.g. prev/cur/next).
type InfoHashWindow struct {
	Primary      [20]byte
	Secondary    [20]byte
	HasSecondary bool
	Accepted     [][20]byte
}

// InfoHashProvider returns the current active InfoHashWindow for rotating discovery.
type InfoHashProvider func() InfoHashWindow

type dhtNode struct {
	id   [20]byte
	addr netip.AddrPort
}

type dhtTokenEntry struct {
	node  dhtNode
	token []byte
	seen  time.Time
}

type pendingDHTQuery struct {
	ch     chan map[string]any
	target netip.AddrPort
	query  string
}

// DHTClient implements BEP 5 BitTorrent Mainline DHT peer discovery & announcement.
// It can multiplex on an existing UDP socket (where all DHT packets start with 'd' = 0x64,
// completely disjoint from wg-mesh PQ control/transport packets).
type DHTClient struct {
	nodeID      [20]byte
	infoHash    [20]byte
	infoHashFn  InfoHashProvider
	announcePrt uint16
	impliedPort bool
	bootstrap   []string
	sendUDP     func(addr *net.UDPAddr, data []byte) error
	onPeer      PeerCallback

	mu              sync.Mutex
	healthyFn       func() bool
	knownNodes      map[netip.AddrPort]dhtNode
	tokens          map[netip.AddrPort]dhtTokenEntry
	localPeers      map[netip.AddrPort]time.Time // peers announced to us for infoHash
	pending         map[string]pendingDHTQuery
	tokenSecretCur  [32]byte
	tokenSecretPrev [32]byte
	tokenRotatedAt  time.Time
	statsAnn        int
	statsDiscov     int
	lastAnnounce    time.Time
}

// NewDHTClient creates a BEP 5 DHT node sharing sendUDP with the control socket.
func NewDHTClient(infoHash [20]byte, announcePort uint16, impliedPort bool, bootstrap []string, sendUDP func(*net.UDPAddr, []byte) error, onPeer PeerCallback) *DHTClient {
	if len(bootstrap) == 0 {
		bootstrap = DefaultDHTBootstrap
	}
	c := &DHTClient{
		infoHash:       infoHash,
		announcePrt:    announcePort,
		impliedPort:    impliedPort,
		bootstrap:      bootstrap,
		sendUDP:        sendUDP,
		onPeer:         onPeer,
		knownNodes:     make(map[netip.AddrPort]dhtNode),
		tokens:         make(map[netip.AddrPort]dhtTokenEntry),
		localPeers:     make(map[netip.AddrPort]time.Time),
		pending:        make(map[string]pendingDHTQuery),
		tokenRotatedAt: time.Now(),
	}
	_, _ = rand.Read(c.nodeID[:])
	_, _ = rand.Read(c.tokenSecretCur[:])
	_, _ = rand.Read(c.tokenSecretPrev[:])
	return c
}

// SetInfoHashProvider configures dynamic time-window InfoHash rotation with pre-warm/grace overlap.
func (c *DHTClient) SetInfoHashProvider(fn InfoHashProvider) {
	c.mu.Lock()
	c.infoHashFn = fn
	c.mu.Unlock()
}

// SetAnnouncePort updates the UDP control port reported in DHT announce_peer messages
// (e.g., after an automatic NAT conntrack blackhole socket rebind).
func (c *DHTClient) SetAnnouncePort(port uint16) {
	if port == 0 {
		return
	}
	c.mu.Lock()
	c.announcePrt = port
	c.mu.Unlock()
}

func (c *DHTClient) currentAnnouncePort() uint16 {
	c.mu.Lock()
	p := c.announcePrt
	c.mu.Unlock()
	return p
}

func (c *DHTClient) currentInfoHashWindow() InfoHashWindow {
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

func (c *DHTClient) matchesInfoHash(ih []byte) bool {
	if len(ih) != 20 {
		return false
	}
	w := c.currentInfoHashWindow()
	if bytes.Equal(ih, w.Primary[:]) {
		return true
	}
	if w.HasSecondary && bytes.Equal(ih, w.Secondary[:]) {
		return true
	}
	for _, acc := range w.Accepted {
		if bytes.Equal(ih, acc[:]) {
			return true
		}
	}
	return false
}

func (c *DHTClient) Stats() (knownNodes int, announcedNodes int, discoveredPeers int, lastAnnounce time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.knownNodes), c.statsAnn, c.statsDiscov, c.lastAnnounce
}

// SetHealthyCheck registers an optional callback indicating all known mesh peers are healthy.
// When true (and outside InfoHash rotation overlap), DHT announce relaxes from 90s to 5m.
func (c *DHTClient) SetHealthyCheck(fn func() bool) {
	c.mu.Lock()
	c.healthyFn = fn
	c.mu.Unlock()
}

func (c *DHTClient) isMeshHealthy() bool {
	c.mu.Lock()
	fn := c.healthyFn
	c.mu.Unlock()
	return fn != nil && fn()
}

// Run periodically performs iterative BEP 5 get_peers lookups and announce_peer broadcasts.
func (c *DHTClient) Run(ctx context.Context) {
	// Fast initial bootstrap burst, then adaptive 90s (degraded/rollover) or 5m (healthy mesh).
	delays := []time.Duration{500 * time.Millisecond, 10 * time.Second, 30 * time.Second}
	for _, d := range delays {
		select {
		case <-ctx.Done():
			return
		case <-time.After(d):
			c.AnnounceOnce(ctx)
		}
	}

	lastRun := time.Now()
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			w := c.currentInfoHashWindow()
			intv := 90 * time.Second
			if !w.HasSecondary && c.isMeshHealthy() {
				intv = 5 * time.Minute
			}
			if time.Since(lastRun) >= intv {
				c.AnnounceOnce(ctx)
				lastRun = time.Now()
			}
		}
	}
}

// HandlePacket processes an incoming bencoded BEP 5 UDP packet (must start with 'd').
func (c *DHTClient) HandlePacket(src *net.UDPAddr, data []byte) {
	if len(data) < 2 || data[0] != 'd' {
		return
	}
	val, err := BencodeDecode(data)
	if err != nil {
		return
	}
	dict, ok := val.(map[string]any)
	if !ok {
		return
	}
	yBytes, ok := dict["y"].([]byte)
	if !ok || len(yBytes) != 1 {
		return
	}
	switch yBytes[0] {
	case 'r':
		// Response to one of our outgoing queries
		tBytes, ok := dict["t"].([]byte)
		if !ok || len(tBytes) == 0 {
			return
		}
		c.handleResponse(src, string(tBytes), dict)
	case 'q':
		// Incoming DHT query (ping / find_node / get_peers / announce_peer)
		c.handleQuery(src, dict)
	}
}

func (c *DHTClient) handleResponse(src *net.UDPAddr, tx string, dict map[string]any) {
	srcAP, ok := udpToAddrPort(src)
	if !ok {
		return
	}
	r, ok := dict["r"].(map[string]any)
	if !ok {
		return
	}

	// Strictly require a matching in-flight query (both tx ID AND exact target IP:Port)
	// BEFORE parsing values/tokens/nodes or invoking onPeer (blocks unsolicited ~200x UDP amplification).
	c.mu.Lock()
	pq, exists := c.pending[tx]
	if !exists || pq.target != srcAP {
		c.mu.Unlock()
		return
	}
	delete(c.pending, tx)

	if idBytes, ok := r["id"].([]byte); ok && len(idBytes) == 20 {
		var n dhtNode
		copy(n.id[:], idBytes)
		n.addr = srcAP
		if len(c.knownNodes) < maxDHTKnownNodes {
			c.knownNodes[srcAP] = n
		}
		if tok, ok := r["token"].([]byte); ok && len(tok) > 0 && len(tok) <= 128 {
			c.putTokenLocked(srcAP, dhtTokenEntry{node: n, token: append([]byte(nil), tok...), seen: time.Now()})
		}
	}

	// Parse compact nodes (26B per IPv4 node: 20B ID + 4B IP + 2B Port), capped.
	if nodesBytes, ok := r["nodes"].([]byte); ok {
		parsed := parseCompactNodes4(nodesBytes)
		if len(parsed) > maxDHTResponseNodes {
			parsed = parsed[:maxDHTResponseNodes]
		}
		for _, n := range parsed {
			if len(c.knownNodes) < maxDHTKnownNodes {
				c.knownNodes[n.addr] = n
			}
		}
	}
	c.mu.Unlock()

	// Parse compact peer values ONLY for matching get_peers responses, with strict cap.
	if pq.query == "get_peers" {
		if vals, ok := r["values"].([]any); ok {
			emitted := 0
			for _, v := range vals {
				if emitted >= maxDHTResponsePeers {
					break
				}
				vb, ok := v.([]byte)
				if !ok {
					continue
				}
				for _, ap := range parseCompactPeers4(vb) {
					if emitted >= maxDHTResponsePeers {
						break
					}
					emitted++
					c.mu.Lock()
					c.statsDiscov++
					c.mu.Unlock()
					if c.onPeer != nil {
						c.onPeer(ap, "dht")
					}
				}
			}
		}
	}

	select {
	case pq.ch <- r:
	default:
	}
}

func (c *DHTClient) putTokenLocked(ap netip.AddrPort, entry dhtTokenEntry) {
	if _, exists := c.tokens[ap]; exists {
		c.tokens[ap] = entry
		return
	}
	if len(c.tokens) >= maxDHTTokens {
		now := time.Now()
		var oldestAP netip.AddrPort
		var oldestTime time.Time
		for k, v := range c.tokens {
			if now.Sub(v.seen) > 10*time.Minute {
				delete(c.tokens, k)
				continue
			}
			if oldestTime.IsZero() || v.seen.Before(oldestTime) {
				oldestTime = v.seen
				oldestAP = k
			}
		}
		if len(c.tokens) >= maxDHTTokens && oldestAP.IsValid() {
			delete(c.tokens, oldestAP)
		}
	}
	c.tokens[ap] = entry
}

func (c *DHTClient) putLocalPeerLocked(ap netip.AddrPort, now time.Time) {
	if _, exists := c.localPeers[ap]; exists {
		c.localPeers[ap] = now
		return
	}
	if len(c.localPeers) >= maxDHTLocalPeers {
		var oldestAP netip.AddrPort
		var oldestTime time.Time
		for k, seen := range c.localPeers {
			if now.Sub(seen) > 30*time.Minute {
				delete(c.localPeers, k)
				continue
			}
			if oldestTime.IsZero() || seen.Before(oldestTime) {
				oldestTime = seen
				oldestAP = k
			}
		}
		if len(c.localPeers) >= maxDHTLocalPeers && oldestAP.IsValid() {
			delete(c.localPeers, oldestAP)
		}
	}
	c.localPeers[ap] = now
}

func (c *DHTClient) handleQuery(src *net.UDPAddr, dict map[string]any) {
	tBytes, ok := dict["t"].([]byte)
	if !ok || len(tBytes) == 0 || len(tBytes) > 32 {
		return
	}
	qBytes, ok := dict["q"].([]byte)
	if !ok {
		return
	}
	aDict, ok := dict["a"].(map[string]any)
	if !ok {
		return
	}
	srcAP, srcOK := udpToAddrPort(src)
	if !srcOK {
		return
	}
	if idBytes, ok := aDict["id"].([]byte); ok && len(idBytes) == 20 {
		var n dhtNode
		copy(n.id[:], idBytes)
		n.addr = srcAP
		c.mu.Lock()
		if len(c.knownNodes) < maxDHTKnownNodes {
			c.knownNodes[srcAP] = n
		}
		c.mu.Unlock()
	}

	curIH := c.currentInfoHashWindow().Primary
	q := string(qBytes)
	switch q {
	case "ping":
		resp := map[string]any{
			"t": tBytes,
			"y": "r",
			"r": map[string]any{"id": c.nodeID[:]},
		}
		if b, err := BencodeEncode(resp); err == nil {
			_ = c.sendUDP(src, b)
		}
	case "find_node":
		nodes := c.closestCompactNodes(curIH, 8)
		resp := map[string]any{
			"t": tBytes,
			"y": "r",
			"r": map[string]any{"id": c.nodeID[:], "nodes": nodes},
		}
		if b, err := BencodeEncode(resp); err == nil {
			_ = c.sendUDP(src, b)
		}
	case "get_peers":
		ih, _ := aDict["info_hash"].([]byte)
		tok := c.makeToken(src)
		r := map[string]any{
			"id":    c.nodeID[:],
			"token": tok,
		}
		if c.matchesInfoHash(ih) {
			vals := c.getLocalPeerValues()
			if len(vals) > 0 {
				r["values"] = vals
			} else {
				r["nodes"] = c.closestCompactNodes(curIH, 8)
			}
		} else {
			r["nodes"] = c.closestCompactNodes(curIH, 8)
		}
		resp := map[string]any{"t": tBytes, "y": "r", "r": r}
		if b, err := BencodeEncode(resp); err == nil {
			_ = c.sendUDP(src, b)
		}
	case "announce_peer":
		ih, _ := aDict["info_hash"].([]byte)
		tok, _ := aDict["token"].([]byte)
		if !c.verifyToken(src, tok) {
			// Invalid/forged token: reject with BEP 5 protocol error and NEVER insert into localPeers or dial!
			errResp := map[string]any{
				"t": tBytes,
				"y": "e",
				"e": []any{int64(203), "invalid token"},
			}
			if b, err := BencodeEncode(errResp); err == nil {
				_ = c.sendUDP(src, b)
			}
			return
		}
		if c.matchesInfoHash(ih) {
			port := srcAP.Port()
			implied, _ := aDict["implied_port"].(int64)
			if implied == 0 {
				if p, ok := aDict["port"].(int64); ok && p > 0 && p <= 65535 {
					port = uint16(p)
				}
			}
			peerAP := netip.AddrPortFrom(srcAP.Addr(), port)
			c.mu.Lock()
			c.putLocalPeerLocked(peerAP, time.Now())
			c.statsDiscov++
			c.mu.Unlock()
			if c.onPeer != nil {
				c.onPeer(peerAP, "dht-inbound")
			}
		}
		resp := map[string]any{
			"t": tBytes,
			"y": "r",
			"r": map[string]any{"id": c.nodeID[:]},
		}
		if b, err := BencodeEncode(resp); err == nil {
			_ = c.sendUDP(src, b)
		}
	}
}

func (c *DHTClient) maybeRotateTokenSecretLocked(now time.Time) {
	if now.Sub(c.tokenRotatedAt) >= dhtTokenRotateInterval {
		c.tokenSecretPrev = c.tokenSecretCur
		_, _ = rand.Read(c.tokenSecretCur[:])
		c.tokenRotatedAt = now
	}
}

func computeDHTToken(secret [32]byte, src *net.UDPAddr) []byte {
	ip := src.IP.To4()
	if ip == nil {
		ip = src.IP.To16()
	}
	if ip == nil {
		ip = []byte{0, 0, 0, 0}
	}
	mac := hmac.New(sha256.New, secret[:])
	mac.Write([]byte("wg-mesh-dht-tok:"))
	mac.Write(ip)
	sum := mac.Sum(nil)
	return append([]byte(nil), sum[:8]...)
}

func (c *DHTClient) makeToken(src *net.UDPAddr) []byte {
	c.mu.Lock()
	c.maybeRotateTokenSecretLocked(time.Now())
	sec := c.tokenSecretCur
	c.mu.Unlock()
	return computeDHTToken(sec, src)
}

func (c *DHTClient) verifyToken(src *net.UDPAddr, tok []byte) bool {
	if src == nil || len(tok) != 8 {
		return false
	}
	c.mu.Lock()
	c.maybeRotateTokenSecretLocked(time.Now())
	curSec := c.tokenSecretCur
	prevSec := c.tokenSecretPrev
	c.mu.Unlock()
	expCur := computeDHTToken(curSec, src)
	if subtle.ConstantTimeCompare(tok, expCur) == 1 {
		return true
	}
	expPrev := computeDHTToken(prevSec, src)
	return subtle.ConstantTimeCompare(tok, expPrev) == 1
}

func (c *DHTClient) getLocalPeerValues() []any {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	vals := make([]any, 0, maxDHTGetPeersValues)
	for ap, seen := range c.localPeers {
		if now.Sub(seen) > 30*time.Minute {
			delete(c.localPeers, ap)
			continue
		}
		if len(vals) >= maxDHTGetPeersValues {
			break
		}
		if ap.Addr().Is4() {
			var b [6]byte
			ip4 := ap.Addr().As4()
			copy(b[0:4], ip4[:])
			binary.BigEndian.PutUint16(b[4:6], ap.Port())
			vals = append(vals, b[:])
		}
	}
	return vals
}

func (c *DHTClient) nextTx() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return string(b[:])
}

func (c *DHTClient) sendQuery(ctx context.Context, addr *net.UDPAddr, q string, args map[string]any) (map[string]any, error) {
	targetAP, ok := udpToAddrPort(addr)
	if !ok {
		return nil, fmt.Errorf("invalid dht target addr")
	}
	tx := c.nextTx()
	ch := make(chan map[string]any, 1)
	c.mu.Lock()
	if len(c.pending) >= maxDHTPendingQueries {
		c.mu.Unlock()
		return nil, fmt.Errorf("too many pending dht queries")
	}
	c.pending[tx] = pendingDHTQuery{
		ch:     ch,
		target: targetAP,
		query:  q,
	}
	c.mu.Unlock()

	defer func() {
		c.mu.Lock()
		delete(c.pending, tx)
		c.mu.Unlock()
	}()

	msg := map[string]any{
		"t": []byte(tx),
		"y": "q",
		"q": q,
		"a": args,
	}
	raw, err := BencodeEncode(msg)
	if err != nil {
		return nil, err
	}
	if err := c.sendUDP(addr, raw); err != nil {
		return nil, err
	}

	timer := time.NewTimer(2500 * time.Millisecond)
	defer timer.Stop()
	select {
	case r := <-ch:
		return r, nil
	case <-timer.C:
		return nil, context.DeadlineExceeded
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// AnnounceOnce runs an iterative Kademlia get_peers walk toward infoHash and announces to the closest K nodes.
// During symmetric pre-warm/grace rotation overlap windows, it dual-announces BOTH Primary and Secondary
// InfoHashes so the upcoming DHT neighborhood is pre-warmed before rollover and lagging peers stay reachable.
func (c *DHTClient) AnnounceOnce(ctx context.Context) {
	w := c.currentInfoHashWindow()
	c.announceForHash(ctx, w.Primary, true, true)
	if w.HasSecondary && w.Secondary != w.Primary {
		c.announceForHash(ctx, w.Secondary, true, false)
	}
}

func (c *DHTClient) announceForHash(ctx context.Context, targetIH [20]byte, doAnnounce bool, updateStats bool) {
	// 1. Resolve bootstrap addresses if knownNodes is small
	queried := make(map[netip.AddrPort]bool)
	candidates := make([]dhtNode, 0, 64)

	c.mu.Lock()
	for _, n := range c.knownNodes {
		candidates = append(candidates, n)
	}
	c.mu.Unlock()

	if len(candidates) < 16 {
		for _, hostPort := range c.bootstrap {
			udpAddr, err := net.ResolveUDPAddr("udp4", hostPort)
			if err != nil {
				continue
			}
			if ap, ok := udpToAddrPort(udpAddr); ok {
				candidates = append(candidates, dhtNode{addr: ap})
			}
		}
	}

	// 2. Iterative get_peers (up to 4 rounds, concurrency 8)
	for round := 0; round < 4; round++ {
		if ctx.Err() != nil {
			return
		}
		sortByDistance(candidates, targetIH)
		batch := make([]dhtNode, 0, 8)
		for _, n := range candidates {
			if !queried[n.addr] {
				queried[n.addr] = true
				batch = append(batch, n)
				if len(batch) >= 8 {
					break
				}
			}
		}
		if len(batch) == 0 {
			break
		}

		var wg sync.WaitGroup
		var newMu sync.Mutex
		var newNodes []dhtNode
		for _, target := range batch {
			wg.Add(1)
			go func(n dhtNode) {
				defer wg.Done()
				ua := net.UDPAddrFromAddrPort(n.addr)
				r, err := c.sendQuery(ctx, ua, "get_peers", map[string]any{
					"id":        c.nodeID[:],
					"info_hash": targetIH[:],
				})
				if err != nil || r == nil {
					return
				}
				if nb, ok := r["nodes"].([]byte); ok {
					parsed := parseCompactNodes4(nb)
					if len(parsed) > maxDHTResponseNodes {
						parsed = parsed[:maxDHTResponseNodes]
					}
					newMu.Lock()
					newNodes = append(newNodes, parsed...)
					newMu.Unlock()
				}
			}(target)
		}
		wg.Wait()
		candidates = append(candidates, newNodes...)
	}

	if !doAnnounce {
		return
	}

	// 3. Announce to the closest 8 nodes that gave us valid tokens!
	c.mu.Lock()
	tokenList := make([]dhtTokenEntry, 0, len(c.tokens))
	now := time.Now()
	for ap, te := range c.tokens {
		if now.Sub(te.seen) > 10*time.Minute {
			delete(c.tokens, ap)
			continue
		}
		tokenList = append(tokenList, te)
	}
	c.mu.Unlock()

	sort.Slice(tokenList, func(i, j int) bool {
		return xorLess(tokenList[i].node.id, tokenList[j].node.id, targetIH)
	})
	if len(tokenList) > 8 {
		tokenList = tokenList[:8]
	}

	announced := 0
	var annMu sync.Mutex
	var wg sync.WaitGroup
	for _, te := range tokenList {
		wg.Add(1)
		go func(entry dhtTokenEntry) {
			defer wg.Done()
			implied := 0
			if c.impliedPort {
				implied = 1
			}
			ua := net.UDPAddrFromAddrPort(entry.node.addr)
			_, err := c.sendQuery(ctx, ua, "announce_peer", map[string]any{
				"id":           c.nodeID[:],
				"implied_port": implied,
				"info_hash":    targetIH[:],
				"port":         int(c.currentAnnouncePort()),
				"token":        entry.token,
			})
			if err == nil {
				annMu.Lock()
				announced++
				annMu.Unlock()
			}
		}(te)
	}
	wg.Wait()

	if updateStats {
		c.mu.Lock()
		c.statsAnn = announced
		c.lastAnnounce = time.Now()
		knownCnt := len(c.knownNodes)
		c.mu.Unlock()
		if announced > 0 || knownCnt > 0 {
			log.Printf("[dht] info_hash=%x announced=%d/%d known_nodes=%d", targetIH[:6], announced, len(tokenList), knownCnt)
		}
	}
}

func (c *DHTClient) closestCompactNodes(target [20]byte, max int) []byte {
	c.mu.Lock()
	list := make([]dhtNode, 0, len(c.knownNodes))
	for _, n := range c.knownNodes {
		list = append(list, n)
	}
	c.mu.Unlock()

	sortByDistance(list, target)
	if len(list) > max {
		list = list[:max]
	}
	out := make([]byte, 0, len(list)*26)
	for _, n := range list {
		if !n.addr.Addr().Is4() {
			continue
		}
		out = append(out, n.id[:]...)
		ip4 := n.addr.Addr().As4()
		out = append(out, ip4[:]...)
		out = binary.BigEndian.AppendUint16(out, n.addr.Port())
	}
	return out
}

func parseCompactNodes4(b []byte) []dhtNode {
	var out []dhtNode
	for i := 0; i+26 <= len(b); i += 26 {
		var n dhtNode
		copy(n.id[:], b[i:i+20])
		ip := netip.AddrFrom4([4]byte{b[i+20], b[i+21], b[i+22], b[i+23]})
		port := binary.BigEndian.Uint16(b[i+24 : i+26])
		if port == 0 || !ip.IsValid() || ip.IsUnspecified() {
			continue
		}
		n.addr = netip.AddrPortFrom(ip, port)
		out = append(out, n)
	}
	return out
}

func parseCompactPeers4(b []byte) []netip.AddrPort {
	var out []netip.AddrPort
	for i := 0; i+6 <= len(b); i += 6 {
		ip := netip.AddrFrom4([4]byte{b[i], b[i+1], b[i+2], b[i+3]})
		port := binary.BigEndian.Uint16(b[i+4 : i+6])
		if port == 0 || !ip.IsValid() || ip.IsUnspecified() {
			continue
		}
		out = append(out, netip.AddrPortFrom(ip, port))
	}
	return out
}

func udpToAddrPort(u *net.UDPAddr) (netip.AddrPort, bool) {
	if u == nil || u.Port <= 0 || u.Port > 65535 {
		return netip.AddrPort{}, false
	}
	ip4 := u.IP.To4()
	if ip4 != nil {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte{ip4[0], ip4[1], ip4[2], ip4[3]}), uint16(u.Port)), true
	}
	if addr, ok := netip.AddrFromSlice(u.IP); ok {
		return netip.AddrPortFrom(addr.Unmap(), uint16(u.Port)), true
	}
	return netip.AddrPort{}, false
}

func sortByDistance(nodes []dhtNode, target [20]byte) {
	sort.Slice(nodes, func(i, j int) bool {
		return xorLess(nodes[i].id, nodes[j].id, target)
	})
}

func xorLess(a, b, target [20]byte) bool {
	for i := 0; i < 20; i++ {
		da := a[i] ^ target[i]
		db := b[i] ^ target[i]
		if da != db {
			return da < db
		}
	}
	return false
}

func FormatInfoHash(ih [20]byte) string {
	return fmt.Sprintf("%x", ih)
}

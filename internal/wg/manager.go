package wg

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vincent-163/wg-mesh/internal/crypto"
)

var (
	ErrInvalidInterface = errors.New("invalid network interface name")
	ErrInvalidEndpoint  = errors.New("invalid wireguard endpoint")
)

// ValidateInterfaceName verifies iface conforms to Linux IFNAMSIZ (1..15) safe ASCII rules
// and cannot smuggle flags or path characters into `ip`/`wg` commands.
func ValidateInterfaceName(name string) error {
	if len(name) == 0 || len(name) > 15 {
		return fmt.Errorf("%w: length %d (must be 1..15)", ErrInvalidInterface, len(name))
	}
	if name == "." || name == ".." || name[0] == '-' {
		return fmt.Errorf("%w: %q", ErrInvalidInterface, name)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.'
		if !ok {
			return fmt.Errorf("%w: invalid char in %q", ErrInvalidInterface, name)
		}
	}
	return nil
}

// SanitizeCommentField stops at the first CR/LF/NUL and keeps only safe printable ASCII
// [a-zA-Z0-9._:/-] so INI comments in wireguard.conf can never contain injected lines or control characters.
func SanitizeCommentField(s string) string {
	var sb strings.Builder
	for i := 0; i < len(s) && sb.Len() < 64; i++ {
		c := s[i]
		if c == '\r' || c == '\n' || c == 0 {
			break
		}
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-' || c == ':' || c == '/'
		if ok {
			sb.WriteByte(c)
		}
	}
	return sb.String()
}

func validateStrictEndpoint(ep string) (string, bool) {
	if ep == "" {
		return "", false
	}
	for i := 0; i < len(ep); i++ {
		if ep[i] <= 0x20 || ep[i] >= 0x7f {
			return "", false
		}
	}
	ap, err := netip.ParseAddrPort(ep)
	if err != nil || !ap.IsValid() || ap.Port() == 0 {
		return "", false
	}
	return ap.String(), true
}

func writeFileAtomic0600(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".wg-conf-tmp-*")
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

// PeerSpec describes a WireGuard peer entry to write into wireguard.conf and sync to kernel wg.
type PeerSpec struct {
	PublicKey           string
	PresharedKey        string // Ephemeral per-peer rotated PQ WGPairPSK (live syncconf ONLY, never written to disk)
	AllowedIP           string // single host IP e.g. "192.168.38.2"
	Endpoint            string // active endpoint (either direct IP:WGPort or local relay 127.0.0.1:RelayPort)
	DirectEndpoint      string // metadata comment only
	LinkMode            string // "direct", "direct-nat", or "relay:<peer>"
	Hostname            string
	PersistentKeepalive int
}

// PeerRuntimeStats holds live WireGuard kernel metrics from `wg show <iface> dump`.
type PeerRuntimeStats struct {
	PublicKey       string
	Endpoint        string
	LatestHandshake time.Time
	RxBytes         uint64
	TxBytes         uint64
}

// Manager manages the local WireGuard keypair, wireguard.conf file, and kernel wg interface.
type Manager struct {
	mu            sync.Mutex
	iface         string
	confPath      string
	listenPort    uint16
	prefixBits    int
	privateKey    crypto.Key
	publicKey     crypto.Key
	localIP       netip.Addr
	wgPSK         crypto.Key
	dryRun        bool
	ifaceCreated  bool
	syncedOnce    bool
	lastAppliedIP netip.Addr
	lastDiskConf  string
	lastLiveConf  string
	appliedPeers  map[string]PeerSpec
	execWG        func(args []string, stdin string) ([]byte, error)
}

// NewManager initializes a WireGuard Manager. If wireguard.conf already contains a valid PrivateKey
// (and optionally Address), it reuses them; otherwise it generates a fresh Curve25519 private key locally.
func NewManager(iface string, confPath string, listenPort uint16, prefixBits int, wgPSK crypto.Key, dryRun bool) (*Manager, error) {
	if err := ValidateInterfaceName(iface); err != nil {
		return nil, err
	}
	m := &Manager{
		iface:        iface,
		confPath:     confPath,
		listenPort:   listenPort,
		prefixBits:   prefixBits,
		wgPSK:        wgPSK,
		dryRun:       dryRun,
		appliedPeers: make(map[string]PeerSpec),
	}

	if err := os.MkdirAll(filepath.Dir(confPath), 0o700); err != nil {
		return nil, err
	}

	// Try to load existing PrivateKey & Address from wireguard.conf
	priv, existingAddr := loadExistingInterface(confPath)
	if !priv.IsZero() {
		pub, err := crypto.PublicKeyFromPrivate(priv)
		if err != nil {
			return nil, fmt.Errorf("derive pubkey from existing PrivateKey: %w", err)
		}
		m.privateKey = priv
		m.publicKey = pub
		m.localIP = existingAddr
	} else {
		priv, pub, err := crypto.GenerateKeyPair()
		if err != nil {
			return nil, fmt.Errorf("generate wg keypair: %w", err)
		}
		m.privateKey = priv
		m.publicKey = pub
	}
	return m, nil
}

func loadExistingInterface(path string) (crypto.Key, netip.Addr) {
	var priv crypto.Key
	var ip netip.Addr
	f, err := os.Open(path)
	if err != nil {
		return priv, ip
	}
	defer f.Close()

	section := ""
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			continue
		}
		if section != "interface" {
			continue
		}
		if eq := strings.IndexByte(line, '='); eq > 0 {
			k := strings.ToLower(strings.TrimSpace(line[:eq]))
			v := strings.TrimSpace(line[eq+1:])
			switch k {
			case "privatekey":
				if parsed, err := crypto.ParseKey(v); err == nil {
					priv = parsed
				}
			case "address":
				first := strings.TrimSpace(strings.Split(v, ",")[0])
				if pfx, err := netip.ParsePrefix(first); err == nil && pfx.Addr().Is4() {
					ip = pfx.Addr()
				} else if addr, err := netip.ParseAddr(first); err == nil && addr.Is4() {
					ip = addr
				}
			}
		}
	}
	return priv, ip
}

func (m *Manager) PrivateKey() crypto.Key { return m.privateKey }
func (m *Manager) PublicKey() crypto.Key  { return m.publicKey }
func (m *Manager) LocalIP() netip.Addr {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.localIP
}
func (m *Manager) InterfaceName() string { return m.iface }
func (m *Manager) ListenPort() uint16 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.listenPort
}
func (m *Manager) ConfPath() string { return m.confPath }

// RotateListenPort rebinds the WireGuard interface's UDP ListenPort to a fresh ephemeral port
// (`wg set <iface> listen-port 0` followed by `wg show <iface> listen-port`) so that stale
// [ASSURED] upstream NAT conntrack entries pinned to the old source port and old public egress IP
// are immediately bypassed. Remote WireGuard peers natively follow the new source port via roaming.
func (m *Manager) RotateListenPort() (uint16, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	oldPort := m.listenPort
	if m.dryRun {
		// Pick an actually available ephemeral UDP port distinct from oldPort for realistic dry-run/tests.
		var picked uint16
		for i := 0; i < 8; i++ {
			c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
			if err != nil {
				break
			}
			p := uint16(c.LocalAddr().(*net.UDPAddr).Port)
			_ = c.Close()
			if p != 0 && p != oldPort {
				picked = p
				break
			}
		}
		if picked == 0 {
			if oldPort == 65535 || oldPort == 0 {
				picked = 40000
			} else {
				picked = oldPort + 1
			}
		}
		m.listenPort = picked
		return picked, nil
	}

	if !m.ifaceCreated {
		return oldPort, nil
	}

	out, err := m.runWG([]string{"set", m.iface, "listen-port", "0"}, "")
	if err != nil {
		return oldPort, fmt.Errorf("wg set %s listen-port 0: %w (%s)", m.iface, err, strings.TrimSpace(string(out)))
	}
	portOut, err := m.runWG([]string{"show", m.iface, "listen-port"}, "")
	if err != nil {
		return oldPort, fmt.Errorf("wg show %s listen-port: %w (%s)", m.iface, err, strings.TrimSpace(string(portOut)))
	}
	parsed, err := strconv.ParseUint(strings.TrimSpace(string(portOut)), 10, 16)
	if err != nil || parsed == 0 {
		return oldPort, fmt.Errorf("wg show %s listen-port invalid output %q", m.iface, strings.TrimSpace(string(portOut)))
	}
	m.listenPort = uint16(parsed)
	return m.listenPort, nil
}

// LastLiveConfig returns the most recently rendered live WireGuard config sent to `wg syncconf /dev/stdin`.
func (m *Manager) LastLiveConfig() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastLiveConf
}

func (m *Manager) SetLocalIP(ip netip.Addr) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.localIP = ip
}

func (m *Manager) runWG(args []string, stdin string) ([]byte, error) {
	if m.execWG != nil {
		return m.execWG(args, stdin)
	}
	cmd := exec.Command("wg", args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	return cmd.CombinedOutput()
}

func (m *Manager) normalizePeerSpec(p PeerSpec) (PeerSpec, bool) {
	pubKey, err := crypto.ParseKey(p.PublicKey)
	if err != nil || pubKey.IsZero() {
		return PeerSpec{}, false
	}
	allowedAddr, err := netip.ParseAddr(strings.TrimSpace(p.AllowedIP))
	if err != nil || !allowedAddr.Is4() {
		return PeerSpec{}, false
	}
	var pskKey crypto.Key
	if p.PresharedKey != "" {
		if parsed, err := crypto.ParseKey(p.PresharedKey); err == nil && !parsed.IsZero() {
			pskKey = parsed
		}
	}
	if pskKey.IsZero() && !m.wgPSK.IsZero() {
		pskKey = m.wgPSK
	}
	cleanEP := ""
	if ep, ok := validateStrictEndpoint(p.Endpoint); ok {
		cleanEP = ep
	}
	ka := p.PersistentKeepalive
	if ka <= 0 {
		ka = 25
	}
	pskStr := ""
	if !pskKey.IsZero() {
		pskStr = pskKey.Base64()
	}
	return PeerSpec{
		PublicKey:           pubKey.Base64(),
		PresharedKey:        pskStr,
		AllowedIP:           allowedAddr.Unmap().String(),
		Endpoint:            cleanEP,
		DirectEndpoint:      p.DirectEndpoint,
		LinkMode:            p.LinkMode,
		Hostname:            p.Hostname,
		PersistentKeepalive: ka,
	}, true
}

// Sync writes wireguard.conf (WITHOUT ephemeral rotated WGPairPSK, preserving forward secrecy on disk
// and minimizing flash wear) atomically with chmod 0600. On initial sync it applies full `wg syncconf /dev/stdin`;
// on steady-state updates it applies incremental per-peer `wg set` so rotating one peer's WGPairPSK NEVER
// clobbers another peer's (or its own) kernel-roamed NAT/WSL2 endpoint!
func (m *Manager) Sync(peers []PeerSpec) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	sort.Slice(peers, func(i, j int) bool {
		return peers[i].AllowedIP < peers[j].AllowedIP
	})

	diskConf := m.renderConfig(peers, true, false)
	liveConf := m.renderConfig(peers, false, true)

	if m.ifaceCreated && m.syncedOnce && diskConf == m.lastDiskConf && liveConf == m.lastLiveConf {
		return nil
	}

	if diskConf != m.lastDiskConf {
		if err := writeFileAtomic0600(m.confPath, []byte(diskConf)); err != nil {
			return fmt.Errorf("write %s: %w", m.confPath, err)
		}
		m.lastDiskConf = diskConf
	}

	desired := make(map[string]PeerSpec, len(peers))
	for _, p := range peers {
		if norm, ok := m.normalizePeerSpec(p); ok {
			desired[norm.PublicKey] = norm
		}
	}

	if m.dryRun {
		m.lastLiveConf = liveConf
		m.appliedPeers = desired
		m.syncedOnce = true
		return nil
	}

	if err := m.ensureInterfaceLocked(); err != nil {
		return err
	}

	if !m.syncedOnce {
		// Initial sync: configure Interface PrivateKey/ListenPort + initial peers atomically via stdin.
		out, err := m.runWG([]string{"syncconf", m.iface, "/dev/stdin"}, liveConf)
		if err != nil {
			return fmt.Errorf("wg syncconf %s: %w (%s)", m.iface, err, strings.TrimSpace(string(out)))
		}
		m.syncedOnce = true
		m.appliedPeers = desired
		m.lastLiveConf = liveConf
		return nil
	}

	if liveConf == m.lastLiveConf {
		return nil
	}

	// Steady-state incremental sync: only touch peers whose fields actually changed,
	// and NEVER pass `endpoint` unless the configured endpoint itself changed to a new non-empty address!
	for pk := range m.appliedPeers {
		if _, keep := desired[pk]; !keep {
			out, err := m.runWG([]string{"set", m.iface, "peer", pk, "remove"}, "")
			if err != nil {
				return fmt.Errorf("wg set remove %s: %w (%s)", pk, err, strings.TrimSpace(string(out)))
			}
			delete(m.appliedPeers, pk)
		}
	}

	// Deterministic order for testability and clean logs.
	orderedKeys := make([]string, 0, len(desired))
	for pk := range desired {
		orderedKeys = append(orderedKeys, pk)
	}
	sort.Strings(orderedKeys)

	for _, pk := range orderedKeys {
		spec := desired[pk]
		prev, existed := m.appliedPeers[pk]
		args := []string{"set", m.iface, "peer", pk}
		stdin := ""
		changed := false

		if !existed || spec.AllowedIP != prev.AllowedIP {
			args = append(args, "allowed-ips", spec.AllowedIP+"/32")
			changed = true
		}
		if !existed || spec.PersistentKeepalive != prev.PersistentKeepalive {
			args = append(args, "persistent-keepalive", strconv.Itoa(spec.PersistentKeepalive))
			changed = true
		}
		if spec.Endpoint != "" && (!existed || spec.Endpoint != prev.Endpoint) {
			args = append(args, "endpoint", spec.Endpoint)
			changed = true
		}
		if !existed || spec.PresharedKey != prev.PresharedKey {
			if spec.PresharedKey != "" {
				args = append(args, "preshared-key", "/dev/stdin")
				stdin = spec.PresharedKey + "\n"
			} else {
				args = append(args, "preshared-key", "/dev/null")
			}
			changed = true
		}

		if changed {
			out, err := m.runWG(args, stdin)
			if err != nil {
				return fmt.Errorf("wg set peer %s: %w (%s)", pk, err, strings.TrimSpace(string(out)))
			}
		}
		m.appliedPeers[pk] = spec
	}
	m.lastLiveConf = liveConf
	return nil
}

// SetPeerEndpoint performs a fast, zero-downtime live endpoint switch (e.g. Direct <-> Local Relay)
// using `wg set <iface> peer <pubkey> endpoint <endpoint>` after strict key and endpoint validation.
func (m *Manager) SetPeerEndpoint(pubKeyB64 string, endpoint string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.dryRun || endpoint == "" || !m.ifaceCreated {
		return nil
	}
	pk, err := crypto.ParseKey(pubKeyB64)
	if err != nil {
		return fmt.Errorf("wg set invalid pubkey: %w", err)
	}
	cleanEP, ok := validateStrictEndpoint(endpoint)
	if !ok {
		return fmt.Errorf("%w: %q", ErrInvalidEndpoint, endpoint)
	}
	out, err := m.runWG([]string{"set", m.iface, "peer", pk.Base64(), "endpoint", cleanEP}, "")
	if err != nil {
		return fmt.Errorf("wg set endpoint %s: %w (%s)", cleanEP, err, strings.TrimSpace(string(out)))
	}
	if prev, exists := m.appliedPeers[pk.Base64()]; exists {
		prev.Endpoint = cleanEP
		m.appliedPeers[pk.Base64()] = prev
	}
	return nil
}

// ShowStats parses `wg show <iface> dump` to inspect live WireGuard handshake age and byte counters.
func (m *Manager) ShowStats() (map[string]PeerRuntimeStats, error) {
	m.mu.Lock()
	dry := m.dryRun
	iface := m.iface
	m.mu.Unlock()

	res := make(map[string]PeerRuntimeStats)
	if dry {
		return res, nil
	}
	out, err := exec.Command("wg", "show", iface, "dump").Output()
	if err != nil {
		return res, err
	}
	sc := bufio.NewScanner(bytes.NewReader(out))
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue // skip interface header line
		}
		fields := strings.Split(sc.Text(), "\t")
		if len(fields) < 7 {
			continue
		}
		pub := fields[0]
		ep := fields[2]
		if ep == "(none)" {
			ep = ""
		}
		hsSec, _ := strconv.ParseInt(fields[4], 10, 64)
		rx, _ := strconv.ParseUint(fields[5], 10, 64)
		tx, _ := strconv.ParseUint(fields[6], 10, 64)
		var hsTime time.Time
		if hsSec > 0 {
			hsTime = time.Unix(hsSec, 0)
		}
		res[pub] = PeerRuntimeStats{
			PublicKey:       pub,
			Endpoint:        ep,
			LatestHandshake: hsTime,
			RxBytes:         rx,
			TxBytes:         tx,
		}
	}
	return res, nil
}

func (m *Manager) ensureInterfaceLocked() error {
	if m.ifaceCreated && m.lastAppliedIP == m.localIP {
		return nil
	}
	// Create interface if missing
	if err := exec.Command("ip", "link", "show", "dev", m.iface).Run(); err != nil {
		out, err := exec.Command("ip", "link", "add", "dev", m.iface, "type", "wireguard").CombinedOutput()
		if err != nil {
			return fmt.Errorf("ip link add %s: %w (%s)", m.iface, err, strings.TrimSpace(string(out)))
		}
	}
	// Ensure IP address matches localIP (remove stale addresses if localIP changed during conflict recovery)
	if m.localIP.IsValid() {
		cidr := fmt.Sprintf("%s/%d", m.localIP.String(), m.prefixBits)
		// Check current addresses on iface
		out, _ := exec.Command("ip", "-o", "-4", "addr", "show", "dev", m.iface).Output()
		hasDesired := false
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 4 {
				existing := fields[3]
				if existing == cidr {
					hasDesired = true
				} else {
					_ = exec.Command("ip", "addr", "del", existing, "dev", m.iface).Run()
				}
			}
		}
		if !hasDesired {
			if out, err := exec.Command("ip", "addr", "add", cidr, "dev", m.iface).CombinedOutput(); err != nil {
				return fmt.Errorf("ip addr add %s dev %s: %w (%s)", cidr, m.iface, err, strings.TrimSpace(string(out)))
			}
		}
	}
	// Set MTU 1376 (16B WG-aligned; leaves safe headroom for 1-layer WG 32B + 5B raw relay header + 28B outer IP/UDP = 1441B <= 1450B!)
	_ = exec.Command("ip", "link", "set", "dev", m.iface, "mtu", "1376").Run()
	if out, err := exec.Command("ip", "link", "set", "up", "dev", m.iface).CombinedOutput(); err != nil {
		return fmt.Errorf("ip link set up %s: %w (%s)", m.iface, err, strings.TrimSpace(string(out)))
	}
	m.ifaceCreated = true
	m.lastAppliedIP = m.localIP
	return nil
}

// renderConfig renders WireGuard INI config with strict per-field validation/sanitization
// to guarantee INI injection (CR/LF/directives) is impossible even if callers supply untrusted input.
func (m *Manager) renderConfig(peers []PeerSpec, includeAddress bool, includeEphemeralPSK bool) string {
	var sb strings.Builder
	sb.WriteString("# Managed by wg-mesh (do not hand-edit; IP->PublicKey bindings are immutable FCFS)\n")
	sb.WriteString("[Interface]\n")
	sb.WriteString("PrivateKey = " + m.privateKey.Base64() + "\n")
	if includeAddress && m.localIP.IsValid() {
		fmt.Fprintf(&sb, "Address = %s/%d\n", m.localIP.String(), m.prefixBits)
	}
	if m.listenPort > 0 {
		fmt.Fprintf(&sb, "ListenPort = %d\n", m.listenPort)
	}
	for _, p := range peers {
		// Strictly validate PublicKey and AllowedIP; reject the entire peer entry if malformed.
		pubKey, err := crypto.ParseKey(p.PublicKey)
		if err != nil || pubKey.IsZero() {
			continue
		}
		allowedAddr, err := netip.ParseAddr(strings.TrimSpace(p.AllowedIP))
		if err != nil || !allowedAddr.Is4() {
			continue
		}

		// Determine safe PresharedKey: disk config NEVER includes ephemeral rotated WGPairPSK.
		var pskKey crypto.Key
		if includeEphemeralPSK && p.PresharedKey != "" {
			if parsed, err := crypto.ParseKey(p.PresharedKey); err == nil && !parsed.IsZero() {
				pskKey = parsed
			}
		}
		if pskKey.IsZero() && !m.wgPSK.IsZero() {
			pskKey = m.wgPSK
		}

		sb.WriteString("\n")
		safeHost := SanitizeCommentField(p.Hostname)
		safeMode := SanitizeCommentField(p.LinkMode)
		safeDirect := ""
		if cleanDirect, ok := validateStrictEndpoint(p.DirectEndpoint); ok {
			safeDirect = cleanDirect
		}
		if safeHost != "" || safeMode != "" {
			fmt.Fprintf(&sb, "# host=%s mode=%s direct=%s\n", safeHost, safeMode, safeDirect)
		}
		sb.WriteString("[Peer]\n")
		sb.WriteString("PublicKey = " + pubKey.Base64() + "\n")
		if !pskKey.IsZero() {
			sb.WriteString("PresharedKey = " + pskKey.Base64() + "\n")
		}
		fmt.Fprintf(&sb, "AllowedIPs = %s/32\n", allowedAddr.Unmap().String())
		if cleanEP, ok := validateStrictEndpoint(p.Endpoint); ok {
			sb.WriteString("Endpoint = " + cleanEP + "\n")
		}
		ka := p.PersistentKeepalive
		if ka <= 0 {
			ka = 25
		}
		fmt.Fprintf(&sb, "PersistentKeepalive = %d\n", ka)
	}
	return sb.String()
}

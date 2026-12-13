package wg

import (
	"bufio"
	"bytes"
	"fmt"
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

// PeerSpec describes a WireGuard peer entry to write into wireguard.conf and sync to kernel wg.
type PeerSpec struct {
	PublicKey           string
	PresharedKey        string
	AllowedIP           string // single host IP e.g. "192.168.38.2"
	Endpoint            string // active endpoint (either direct IP:WGPort or local relay 127.0.0.1:RelayPort)
	DirectEndpoint      string // metadata comment only
	LinkMode            string // "direct" or "relay:<peer>"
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
	mu           sync.Mutex
	iface        string
	confPath     string
	listenPort   uint16
	prefixBits   int
	privateKey   crypto.Key
	publicKey    crypto.Key
	localIP      netip.Addr
	wgPSK        crypto.Key
	dryRun        bool
	ifaceCreated  bool
	lastAppliedIP netip.Addr
	lastApplied   string
}

// NewManager initializes a WireGuard Manager. If wireguard.conf already contains a valid PrivateKey
// (and optionally Address), it reuses them; otherwise it generates a fresh Curve25519 private key locally.
func NewManager(iface string, confPath string, listenPort uint16, prefixBits int, wgPSK crypto.Key, dryRun bool) (*Manager, error) {
	m := &Manager{
		iface:      iface,
		confPath:   confPath,
		listenPort: listenPort,
		prefixBits: prefixBits,
		wgPSK:      wgPSK,
		dryRun:     dryRun,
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
func (m *Manager) ListenPort() uint16    { return m.listenPort }
func (m *Manager) ConfPath() string      { return m.confPath }

func (m *Manager) SetLocalIP(ip netip.Addr) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.localIP = ip
}

// Sync writes wireguard.conf (with full [Interface] Address + [Peer] entries) atomically with chmod 0600,
// and applies the live configuration to the kernel WireGuard interface without dropping active sessions.
func (m *Manager) Sync(peers []PeerSpec) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	sort.Slice(peers, func(i, j int) bool {
		return peers[i].AllowedIP < peers[j].AllowedIP
	})

	fullConf := m.renderConfig(peers, true)
	if m.ifaceCreated && fullConf == m.lastApplied {
		return nil
	}
	wgOnlyConf := m.renderConfig(peers, false)

	// Write full wireguard.conf atomically with strict 0600 permissions
	tmpConf := m.confPath + ".tmp"
	if err := os.WriteFile(tmpConf, []byte(fullConf), 0o600); err != nil {
		return fmt.Errorf("write %s: %w", tmpConf, err)
	}
	if err := os.Rename(tmpConf, m.confPath); err != nil {
		return fmt.Errorf("rename %s: %w", m.confPath, err)
	}

	if m.dryRun {
		m.lastApplied = fullConf
		return nil
	}

	if err := m.ensureInterfaceLocked(); err != nil {
		return err
	}

	// Sync live peers using `wg syncconf <iface> /dev/stdin` (does NOT tear down existing handshakes,
	// avoids temp files, and works cleanly under Linux AppArmor enforce profiles for /usr/bin/wg!).
	cmd := exec.Command("wg", "syncconf", m.iface, "/dev/stdin")
	cmd.Stdin = strings.NewReader(wgOnlyConf)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("wg syncconf %s: %w (%s)", m.iface, err, strings.TrimSpace(string(out)))
	}
	m.lastApplied = fullConf
	return nil
}

// SetPeerEndpoint performs a fast, zero-downtime live endpoint switch (e.g. Direct <-> Local Relay)
// using `wg set <iface> peer <pubkey> endpoint <endpoint>`.
func (m *Manager) SetPeerEndpoint(pubKeyB64 string, endpoint string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.dryRun || endpoint == "" || !m.ifaceCreated {
		return nil
	}
	out, err := exec.Command("wg", "set", m.iface, "peer", pubKeyB64, "endpoint", endpoint).CombinedOutput()
	if err != nil {
		return fmt.Errorf("wg set endpoint %s: %w (%s)", endpoint, err, strings.TrimSpace(string(out)))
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
	// Set MTU 1380 (leaves safe headroom for 1-layer WG 60B + 5B raw relay header = 1445B over 1492B PPPoE / 1450B mobile/cloud) & bring UP
	_ = exec.Command("ip", "link", "set", "dev", m.iface, "mtu", "1380").Run()
	if out, err := exec.Command("ip", "link", "set", "up", "dev", m.iface).CombinedOutput(); err != nil {
		return fmt.Errorf("ip link set up %s: %w (%s)", m.iface, err, strings.TrimSpace(string(out)))
	}
	m.ifaceCreated = true
	m.lastAppliedIP = m.localIP
	return nil
}

func (m *Manager) renderConfig(peers []PeerSpec, includeAddress bool) string {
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
		sb.WriteString("\n")
		if p.Hostname != "" || p.LinkMode != "" {
			fmt.Fprintf(&sb, "# host=%s mode=%s direct=%s\n", p.Hostname, p.LinkMode, p.DirectEndpoint)
		}
		sb.WriteString("[Peer]\n")
		sb.WriteString("PublicKey = " + p.PublicKey + "\n")
		psk := p.PresharedKey
		if psk == "" && !m.wgPSK.IsZero() {
			psk = m.wgPSK.Base64()
		}
		if psk != "" {
			sb.WriteString("PresharedKey = " + psk + "\n")
		}
		fmt.Fprintf(&sb, "AllowedIPs = %s/32\n", p.AllowedIP)
		if p.Endpoint != "" {
			sb.WriteString("Endpoint = " + p.Endpoint + "\n")
		}
		ka := p.PersistentKeepalive
		if ka <= 0 {
			ka = 25
		}
		fmt.Fprintf(&sb, "PersistentKeepalive = %d\n", ka)
	}
	return sb.String()
}

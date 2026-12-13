package registry

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/vincent-163/wg-mesh/internal/crypto"
)

var (
	ErrInvalidIP          = errors.New("ip address not usable in subnet")
	ErrInvalidHostname    = errors.New("invalid hostname")
	ErrInvalidEndpoint    = errors.New("invalid endpoint")
	ErrIPConflict         = errors.New("ip address already permanently registered to a different public key")
	ErrPubKeyAlreadyBound = errors.New("public key already permanently bound to another ip address")
	ErrNoFreeIP           = errors.New("no free ip addresses left in subnet")
)

// ValidateHostname checks that s is a safe hostname matching ^[a-zA-Z0-9._-]{1,63}$ (no CR/LF or INI metacharacters).
func ValidateHostname(s string) bool {
	if len(s) == 0 || len(s) > 63 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

// SanitizeHostname strips invalid characters and truncates to 63 characters.
func SanitizeHostname(s string) string {
	var sb strings.Builder
	for i := 0; i < len(s) && sb.Len() < 63; i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			sb.WriteByte(c)
		}
	}
	return sb.String()
}

// ValidateEndpoint strictly parses an IPv4 ip:port endpoint using netip.ParseAddrPort (rejects domains, CR/LF, port 0).
func ValidateEndpoint(s string) (string, bool) {
	if s == "" {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] >= 0x7f {
			return "", false
		}
	}
	ap, err := netip.ParseAddrPort(s)
	if err != nil || !ap.IsValid() || !ap.Addr().Is4() || ap.Port() == 0 {
		return "", false
	}
	return ap.String(), true
}

func writeFileAtomic0600(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".ip-registry-tmp-*")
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

// Binding represents a permanently locked (first-come, first-served) IP -> PublicKey (+ 32B PQKeyID) registration.
type Binding struct {
	IP              string    `json:"ip"`
	PublicKey       string    `json:"public_key"`
	PQKeyID         string    `json:"pq_key_id,omitempty"` // 32-byte SHA-512 commitment to (WGPub || ClassicMcEliecePK)
	Hostname        string    `json:"hostname,omitempty"`
	WGPort          uint16    `json:"wg_port,omitempty"`
	Endpoint        string    `json:"endpoint,omitempty"`         // WireGuard direct endpoint ip:wg_port
	ControlEndpoint string    `json:"control_endpoint,omitempty"` // Control plane UDP endpoint ip:ctrl_port
	RegisteredAt    time.Time `json:"registered_at"`
	LastSeen        time.Time `json:"last_seen"`
	IsLocal         bool      `json:"is_local,omitempty"`
}

type persistedRegistry struct {
	Subnet   string              `json:"subnet"`
	Bindings map[string]*Binding `json:"bindings"`
}

// Registry enforces strict First-Come, First-Served, register-once IP -> PublicKey bindings.
// Once an IP is bound to a PublicKey, no other PublicKey can ever overwrite or hijack it.
// Only dynamic metadata (Endpoint, ControlEndpoint, WGPort, Hostname, LastSeen) may be updated
// by the authenticated holder of the same PublicKey.
type Registry struct {
	mu           sync.RWMutex
	prefix       netip.Prefix
	filePath     string
	byIP         map[string]*Binding // IP -> Binding
	byPubKey     map[string]*Binding // PublicKey base64 -> Binding
	conflictLogs []ConflictEvent
}

// ConflictEvent records a rejected attempt to hijack/overwrite an already-registered IP.
type ConflictEvent struct {
	Time           time.Time `json:"time"`
	IP             string    `json:"ip"`
	OwnerPubKey    string    `json:"owner_public_key"`
	AttackerPubKey string    `json:"attempted_public_key"`
	SourceAddr     string    `json:"source_addr,omitempty"`
}

// NewRegistry creates or loads an immutable IP registry for subnet (e.g., "192.168.38.0/24").
func NewRegistry(subnetCIDR string, registryPath string, existingWGConfPath string) (*Registry, error) {
	pfx, err := netip.ParsePrefix(subnetCIDR)
	if err != nil {
		return nil, fmt.Errorf("parse subnet %q: %w", subnetCIDR, err)
	}
	if !pfx.Addr().Is4() {
		return nil, fmt.Errorf("only IPv4 subnets are supported: %s", subnetCIDR)
	}
	pfx = pfx.Masked()

	r := &Registry{
		prefix:   pfx,
		filePath: registryPath,
		byIP:     make(map[string]*Binding),
		byPubKey: make(map[string]*Binding),
	}

	if registryPath != "" {
		if err := r.loadJSON(registryPath); err != nil && !os.IsNotExist(err) {
			return nil, err
		}
	}
	if existingWGConfPath != "" {
		_ = r.importFromWireGuardConf(existingWGConfPath)
	}
	return r, nil
}

func (r *Registry) Prefix() netip.Prefix {
	return r.prefix
}

func (r *Registry) loadJSON(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var p persistedRegistry
	if err := json.Unmarshal(data, &p); err != nil {
		return fmt.Errorf("unmarshal registry %s: %w", path, err)
	}
	for ip, b := range p.Bindings {
		if b == nil || b.PublicKey == "" {
			continue
		}
		pk, err := crypto.ParseKey(b.PublicKey)
		if err != nil || pk.IsZero() {
			continue
		}
		if b.IP == "" {
			b.IP = ip
		}
		if !r.isUsableHostIPString(b.IP) {
			continue
		}
		cp := *b
		cp.PublicKey = pk.Base64()
		if cp.Hostname != "" && !ValidateHostname(cp.Hostname) {
			cp.Hostname = SanitizeHostname(cp.Hostname)
		}
		if cp.Endpoint != "" {
			if clean, ok := ValidateEndpoint(cp.Endpoint); ok {
				cp.Endpoint = clean
			} else {
				cp.Endpoint = ""
			}
		}
		if cp.ControlEndpoint != "" {
			if clean, ok := ValidateEndpoint(cp.ControlEndpoint); ok {
				cp.ControlEndpoint = clean
			} else {
				cp.ControlEndpoint = ""
			}
		}
		r.byIP[cp.IP] = &cp
		r.byPubKey[cp.PublicKey] = &cp
	}
	return nil
}

// importFromWireGuardConf imports any pre-existing [Peer] IP->PublicKey entries from wireguard.conf
// so manually configured or previously persisted peers are locked against hijacking.
func (r *Registry) importFromWireGuardConf(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	var section string
	var curPub, curAllowed, curEndpoint string
	flushPeer := func() {
		if section != "peer" || curPub == "" || curAllowed == "" {
			return
		}
		pk, err := crypto.ParseKey(curPub)
		if err != nil || pk.IsZero() {
			return
		}
		cleanPub := pk.Base64()
		cleanEP := ""
		if ep, ok := ValidateEndpoint(curEndpoint); ok {
			cleanEP = ep
		}
		for _, part := range strings.Split(curAllowed, ",") {
			part = strings.TrimSpace(part)
			if pfx, err := netip.ParsePrefix(part); err == nil && pfx.Bits() == 32 {
				ipStr := pfx.Addr().String()
				if r.isUsableHostIPString(ipStr) {
					if _, exists := r.byIP[ipStr]; !exists {
						if _, pkExists := r.byPubKey[cleanPub]; !pkExists {
							now := time.Now().UTC()
							b := &Binding{
								IP:           ipStr,
								PublicKey:    cleanPub,
								Endpoint:     cleanEP,
								RegisteredAt: now,
								LastSeen:     now,
							}
							r.byIP[ipStr] = b
							r.byPubKey[cleanPub] = b
						}
					}
				}
			}
		}
	}

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			flushPeer()
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			curPub, curAllowed, curEndpoint = "", "", ""
			continue
		}
		if eq := strings.IndexByte(line, '='); eq > 0 {
			k := strings.ToLower(strings.TrimSpace(line[:eq]))
			v := strings.TrimSpace(line[eq+1:])
			switch k {
			case "publickey":
				curPub = v
			case "allowedips":
				curAllowed = v
			case "endpoint":
				curEndpoint = v
			}
		}
	}
	flushPeer()
	return nil
}

func (r *Registry) saveLocked() error {
	if r.filePath == "" {
		return nil
	}
	p := persistedRegistry{
		Subnet:   r.prefix.String(),
		Bindings: r.byIP,
	}
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeFileAtomic0600(r.filePath, data)
}

func (r *Registry) isUsableHostIP(ip netip.Addr) bool {
	if !ip.Is4() || !r.prefix.Contains(ip) {
		return false
	}
	ip4 := ip.As4()
	net4 := r.prefix.Addr().As4()
	hostBits := 32 - r.prefix.Bits()
	if hostBits <= 1 {
		return false
	}
	ipU := binary.BigEndian.Uint32(ip4[:])
	netU := binary.BigEndian.Uint32(net4[:])
	mask := uint32((1 << hostBits) - 1)
	bcastU := netU | mask
	return ipU != netU && ipU != bcastU
}

func (r *Registry) isUsableHostIPString(s string) bool {
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return false
	}
	return r.isUsableHostIP(ip.Unmap())
}

// IsUsableHostIPString reports whether s is a valid usable host IPv4 address within the mesh subnet.
func (r *Registry) IsUsableHostIPString(s string) bool {
	return r.isUsableHostIPString(strings.TrimSpace(s))
}

// Register enforces First-Come, First-Served, register-once IP ownership and validates metadata fields.
// Returns (changed bool, existingOwnerPub string, err error).
func (r *Registry) Register(ipStr string, pubKey crypto.Key, hostname string, wgPort uint16, endpoint string, controlEndpoint string, isLocal bool) (bool, string, error) {
	ip, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil || !r.isUsableHostIP(ip.Unmap()) {
		return false, "", fmt.Errorf("%w: %q not in usable range of %s", ErrInvalidIP, ipStr, r.prefix)
	}
	if hostname != "" && !ValidateHostname(hostname) {
		return false, "", fmt.Errorf("%w: %q", ErrInvalidHostname, hostname)
	}
	if endpoint != "" {
		clean, ok := ValidateEndpoint(endpoint)
		if !ok {
			return false, "", fmt.Errorf("%w: %q", ErrInvalidEndpoint, endpoint)
		}
		endpoint = clean
	}
	if controlEndpoint != "" {
		clean, ok := ValidateEndpoint(controlEndpoint)
		if !ok {
			return false, "", fmt.Errorf("%w: %q", ErrInvalidEndpoint, controlEndpoint)
		}
		controlEndpoint = clean
	}
	ipStr = ip.Unmap().String()
	pubB64 := pubKey.Base64()
	now := time.Now().UTC()

	r.mu.Lock()
	defer r.mu.Unlock()

	// 1. Check if IP is already permanently bound
	if existing, ok := r.byIP[ipStr]; ok {
		if existing.PublicKey != pubB64 {
			r.conflictLogs = append(r.conflictLogs, ConflictEvent{
				Time:           now,
				IP:             ipStr,
				OwnerPubKey:    existing.PublicKey,
				AttackerPubKey: pubB64,
				SourceAddr:     controlEndpoint,
			})
			if len(r.conflictLogs) > 200 {
				r.conflictLogs = r.conflictLogs[len(r.conflictLogs)-200:]
			}
			return false, existing.PublicKey, fmt.Errorf("%w: %s is locked to %s", ErrIPConflict, ipStr, existing.PublicKey)
		}
		// Same PublicKey -> allowed to update dynamic Endpoint / WGPort / Hostname / LastSeen
		changed := false
		if hostname != "" && existing.Hostname != hostname {
			existing.Hostname = hostname
			changed = true
		}
		if wgPort != 0 && existing.WGPort != wgPort {
			existing.WGPort = wgPort
			changed = true
		}
		if endpoint != "" && existing.Endpoint != endpoint {
			existing.Endpoint = endpoint
			changed = true
		}
		if controlEndpoint != "" && existing.ControlEndpoint != controlEndpoint {
			existing.ControlEndpoint = controlEndpoint
			changed = true
		}
		existing.LastSeen = now
		if isLocal {
			existing.IsLocal = true
		}
		if changed {
			if err := r.saveLocked(); err != nil {
				return false, existing.PublicKey, err
			}
		}
		return changed, existing.PublicKey, nil
	}

	// 2. Check if this PublicKey is already permanently bound to a different IP
	if existingByPK, ok := r.byPubKey[pubB64]; ok && existingByPK.IP != ipStr {
		return false, existingByPK.PublicKey, fmt.Errorf("%w: pubkey %s already bound to %s (attempted %s)",
			ErrPubKeyAlreadyBound, pubKey.Short(), existingByPK.IP, ipStr)
	}

	// 3. First-come, first-served: permanently bind IP -> PublicKey!
	b := &Binding{
		IP:              ipStr,
		PublicKey:       pubB64,
		Hostname:        hostname,
		WGPort:          wgPort,
		Endpoint:        endpoint,
		ControlEndpoint: controlEndpoint,
		RegisteredAt:    now,
		LastSeen:        now,
		IsLocal:         isLocal,
	}
	r.byIP[ipStr] = b
	r.byPubKey[pubB64] = b
	if err := r.saveLocked(); err != nil {
		return false, "", err
	}
	return true, pubB64, nil
}

// BindPQKeyID permanently records a peer's 32-byte PQKeyID on its immutable Binding (FCFS: once bound, cannot change).
func (r *Registry) BindPQKeyID(pubKey crypto.Key, pqKeyID crypto.Key) error {
	if pubKey.IsZero() || pqKeyID.IsZero() {
		return nil
	}
	pubB64 := pubKey.Base64()
	pqB64 := pqKeyID.Base64()

	r.mu.Lock()
	defer r.mu.Unlock()
	b, ok := r.byPubKey[pubB64]
	if !ok {
		return nil
	}
	if b.PQKeyID != "" && b.PQKeyID != pqB64 {
		return fmt.Errorf("%w: peer %s pq_key_id locked to %s (attempted %s)",
			crypto.ErrPQKeyPinMismatch, pubKey.Short(), b.PQKeyID, pqB64)
	}
	if b.PQKeyID == "" {
		b.PQKeyID = pqB64
		return r.saveLocked()
	}
	return nil
}

// ReassignLocalIP is ONLY called during initial bootstrap when the local node's candidate IP
// conflicted with an existing peer on the network and the node has not yet locked its IP with peers.
// It removes ONLY the local node's own provisional entry and binds the new smallest free IP.
func (r *Registry) ReassignLocalIP(oldIP string, newIP string, localPub crypto.Key, hostname string, wgPort uint16) error {
	ip, err := netip.ParseAddr(strings.TrimSpace(newIP))
	if err != nil || !r.isUsableHostIP(ip.Unmap()) {
		return fmt.Errorf("%w: %s", ErrInvalidIP, newIP)
	}
	if hostname != "" && !ValidateHostname(hostname) {
		hostname = SanitizeHostname(hostname)
	}
	newIPStr := ip.Unmap().String()
	pubB64 := localPub.Base64()
	now := time.Now().UTC()

	r.mu.Lock()
	defer r.mu.Unlock()

	if existing, ok := r.byIP[newIPStr]; ok && existing.PublicKey != pubB64 {
		return fmt.Errorf("%w: %s locked to %s", ErrIPConflict, newIPStr, existing.PublicKey)
	}
	if oldB, ok := r.byIP[oldIP]; ok && oldB.PublicKey == pubB64 && oldB.IsLocal {
		delete(r.byIP, oldIP)
		delete(r.byPubKey, pubB64)
	}
	b := &Binding{
		IP:           newIPStr,
		PublicKey:    pubB64,
		Hostname:     hostname,
		WGPort:       wgPort,
		RegisteredAt: now,
		LastSeen:     now,
		IsLocal:      true,
	}
	r.byIP[newIPStr] = b
	r.byPubKey[pubB64] = b
	return r.saveLocked()
}

// SmallestFreeIP scans the subnet strictly from the smallest host address (.1, .2, .3, ...)
// and returns the first IP not in the local registry and not in extraOccupied.
func (r *Registry) SmallestFreeIP(extraOccupied []string) (netip.Addr, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	taken := make(map[string]struct{}, len(r.byIP)+len(extraOccupied))
	for ip := range r.byIP {
		taken[ip] = struct{}{}
	}
	for _, ip := range extraOccupied {
		taken[strings.TrimSpace(ip)] = struct{}{}
	}

	net4 := r.prefix.Addr().As4()
	netU := binary.BigEndian.Uint32(net4[:])
	hostBits := 32 - r.prefix.Bits()
	mask := uint32((1 << hostBits) - 1)
	bcastU := netU | mask

	for cur := netU + 1; cur < bcastU; cur++ {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], cur)
		cand := netip.AddrFrom4(b)
		if _, used := taken[cand.String()]; !used {
			return cand, nil
		}
	}
	return netip.Addr{}, ErrNoFreeIP
}

func (r *Registry) OccupiedIPs() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	ips := make([]string, 0, len(r.byIP))
	for ip := range r.byIP {
		ips = append(ips, ip)
	}
	sort.Slice(ips, func(i, j int) bool {
		ai, _ := netip.ParseAddr(ips[i])
		aj, _ := netip.ParseAddr(ips[j])
		return ai.Less(aj)
	})
	return ips
}

func (r *Registry) ListBindings() []Binding {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Binding, 0, len(r.byIP))
	for _, b := range r.byIP {
		out = append(out, *b)
	}
	sort.Slice(out, func(i, j int) bool {
		ai, _ := netip.ParseAddr(out[i].IP)
		aj, _ := netip.ParseAddr(out[j].IP)
		return ai.Less(aj)
	})
	return out
}

func (r *Registry) GetByIP(ip string) (Binding, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	b, ok := r.byIP[ip]
	if !ok {
		return Binding{}, false
	}
	return *b, true
}

func (r *Registry) GetByPubKey(pubB64 string) (Binding, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	b, ok := r.byPubKey[pubB64]
	if !ok {
		return Binding{}, false
	}
	return *b, true
}

func (r *Registry) Conflicts() []ConflictEvent {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]ConflictEvent, len(r.conflictLogs))
	copy(out, r.conflictLogs)
	return out
}

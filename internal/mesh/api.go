package mesh

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// StatusSnapshot is returned by the local Unix domain socket API (`/status`).
type StatusSnapshot struct {
	Hostname           string       `json:"hostname"`
	Interface          string       `json:"interface"`
	Subnet             string       `json:"subnet"`
	LocalIP            string       `json:"local_ip"`
	PublicKey          string       `json:"public_key"`
	PQKeyID            string       `json:"pq_key_id"`
	PQSuite            string       `json:"pq_suite"`
	PQCachedPeers      int          `json:"pq_cached_peers"`
	PQHandshakes       uint64       `json:"pq_handshakes"`
	PQBootstraps       uint64       `json:"pq_bootstraps"`
	InfoHash           string       `json:"info_hash"`
	ControlPort        uint16       `json:"control_port"`
	WGPort             uint16       `json:"wg_port"`
	ObservedEndpoint   string       `json:"observed_endpoint,omitempty"`
	WireGuardConfPath  string       `json:"wireguard_conf"`
	UptimeSeconds      int64        `json:"uptime_seconds"`
	DroppedInvalidMAC  uint64       `json:"dropped_invalid_mac"`
	DroppedReplay      uint64       `json:"dropped_replay"`
	DHTKnownNodes      int          `json:"dht_known_nodes"`
	DHTAnnouncedNodes  int          `json:"dht_announced_nodes"`
	DHTDiscoveredPeers int          `json:"dht_discovered_peers"`
	TrackersHealthy    int          `json:"trackers_healthy"`
	TrackersTotal      int          `json:"trackers_total"`
	RelayTxPackets     uint64       `json:"relay_tx_packets"`
	RelayRxPackets     uint64       `json:"relay_rx_packets"`
	RelayForwardedPkts uint64       `json:"relay_forwarded_packets"`
	UDPRebinds         uint64       `json:"udp_rebinds,omitempty"`
	WGPortRotations    uint64       `json:"wg_port_rotations,omitempty"`
	Peers              []PeerStatus `json:"peers"`
	Conflicts          int          `json:"conflicts"`
}

type PeerStatus struct {
	PublicKey       string `json:"public_key"`
	PQKeyID         string `json:"pq_key_id,omitempty"`
	PQState         string `json:"pq_state,omitempty"` // "pq-1rtt", "bootstrap", or "pending"
	PQHandshakes    int    `json:"pq_handshakes,omitempty"`
	IP              string `json:"ip"`
	Hostname        string `json:"hostname,omitempty"`
	LinkMode        string `json:"link_mode"` // "direct", "direct-nat", or "relay:<pubkey_short>"
	ActiveEndpoint  string `json:"active_endpoint,omitempty"`
	DirectEndpoint  string `json:"direct_endpoint,omitempty"`
	ControlEndpoint string `json:"control_endpoint,omitempty"`
	DirectReachable bool   `json:"direct_reachable"`
	DirectRTTMs     int64  `json:"direct_rtt_ms"`
	RelayVia        string `json:"relay_via,omitempty"`
	RelayRTTMs      int64  `json:"relay_rtt_ms,omitempty"`
	WGHandshakeAgo  string `json:"wg_handshake_ago,omitempty"`
	WGRxBytes       uint64 `json:"wg_rx_bytes"`
	WGTxBytes       uint64 `json:"wg_tx_bytes"`
	LinkSwitchCount int    `json:"link_switch_count"`
	LastSeenAgo     string `json:"last_seen_ago"`
}

func (e *Engine) startLocalAPI(ctx context.Context) error {
	if e.cfg.SocketPath == "" {
		return nil
	}
	dir := filepath.Dir(e.cfg.SocketPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}

	// Bind a randomized temporary socket inside the 0700 directory, chmod 0600 BEFORE publishing,
	// then atomically rename into place so there is zero Listen->Chmod permission race window!
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	tmpSock := filepath.Join(dir, ".wg-mesh-"+hex.EncodeToString(rnd[:])+".sock")
	_ = os.Remove(tmpSock)

	ln, err := net.Listen("unix", tmpSock)
	if err != nil {
		return err
	}
	if err := os.Chmod(tmpSock, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(tmpSock)
		return err
	}
	if err := os.Rename(tmpSock, e.cfg.SocketPath); err != nil {
		_ = ln.Close()
		_ = os.Remove(tmpSock)
		return err
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(e.Status())
	})
	mux.HandleFunc("/registry", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"subnet":    e.reg.Prefix().String(),
			"bindings":  e.reg.ListBindings(),
			"conflicts": e.reg.Conflicts(),
		})
	})

	srv := &http.Server{Handler: mux}
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		_ = os.Remove(e.cfg.SocketPath)
	}()
	go func() {
		_ = srv.Serve(ln)
	}()
	return nil
}

package mesh

import (
	"encoding/json"
	"errors"

	"github.com/vincent-163/wg-mesh/internal/crypto"
)

const (
	// Inner framed message tags carried inside encrypted TransportSession packets.
	FrameControlJSON      byte = 0x10 // JSON ControlMsg
	FrameRelayWGForward   byte = 0x11 // [1B tag][32B destPub][raw WireGuard UDP packet]
	FrameRelayWGDeliver   byte = 0x12 // [1B tag][32B srcPub][raw WireGuard UDP packet]
	FrameRelayCtrlForward byte = 0x13 // [1B tag][32B destPub][raw PQ handshake/transport packet]
	FrameRelayCtrlDeliver byte = 0x14 // [1B tag][32B srcPub][raw PQ handshake/transport packet]
	FrameDirectWG         byte = 0x15 // [1B tag][raw WireGuard UDP packet over NAT-punched direct UDP]

	// Upper-layer reliable static Classic McEliece PK sync frames (carried over PSK+ephemeral-PQ+X25519 bootstrap session).
	FramePQPubKeyReq   byte = 0x16 // [1B tag][1B flags][32B localPQID][32B wantRemotePQID]
	FramePQPubKeyChunk byte = 0x17 // [1B tag][32B senderPQID][4B totalLen LE][4B offset LE][chunk <= 1100B]
	FramePQPubKeyAck   byte = 0x18 // [1B tag][32B senderPQID][1B complete][2B missingCount LE][missingIdx uint16 LE...]
)

const (
	MsgRegister       = "register"
	MsgRegisterAck    = "register_ack"
	MsgRegisterReject = "register_reject"
	MsgPeerExchange   = "peer_exchange"
	MsgPing           = "ping"
	MsgPong           = "pong"
	MsgHolePunch        = "hole_punch"
	MsgLinkHint         = "link_hint"
	MsgRelayCircuitOpen = "relay_circuit_open" // A -> R: request/refresh secret 32-bit fwdCircuitID for target B
	MsgRelayCircuitAck  = "relay_circuit_ack"  // R -> A: secret 32-bit fwdCircuitID for 0x0B toward B
	MsgRelayCircuitBind = "relay_circuit_bind" // R -> B: secret 32-bit dlvCircuitID for 0x0C from A
)

// ControlMsg is exchanged over authenticated PQ-1RTT transport sessions.
type ControlMsg struct {
	Type string `json:"type"`

	// Register / RegisterAck / RegisterReject
	IP                 string   `json:"ip,omitempty"`
	Hostname           string   `json:"hostname,omitempty"`
	PQKeyID            string   `json:"pq_key_id,omitempty"` // 32-byte SHA-512 fingerprint of (WGPub || ClassicMcEliecePK)
	WGPort             uint16   `json:"wg_port,omitempty"`
	ControlPort        uint16   `json:"control_port,omitempty"`
	LANEndpoints       []string `json:"lan_endpoints,omitempty"` // local private LAN ip:ctrl_port endpoints for LAN-first direct connections
	Reason             string   `json:"reason,omitempty"`
	OwnerPubKey        string   `json:"owner_pubkey,omitempty"`
	OccupiedIPs        []string `json:"occupied_ips,omitempty"`
	ObservedAddress    string   `json:"observed_address,omitempty"`     // STUN-like observed ip:ctrl_port of receiver
	ObservedWGEndpoint string   `json:"observed_wg_endpoint,omitempty"` // observed public ip:wg_port from kernel `wg show` (for 1-layer Cone NAT punching!)
	WGSymmetricNAT      bool     `json:"wg_symmetric_nat,omitempty"`      // true if sender's :51820 NAT port varies per destination
	RawWGCap            bool     `json:"raw_wg_cap,omitempty"`            // supports authenticated 1-layer zero-double-crypto raw WG mux/relay (0x0A/0x0B/0x0C)
	NativeWGUnavailable bool     `json:"native_wg_unavailable,omitempty"` // true when sender's kernel WG socket cannot receive external UDP (e.g. WSL2 mirrored)

	// Authenticated LinkHint (e.g. "direct-nat") so link mode transitions NEVER rely on unauthenticated raw WG packets
	LinkMode string `json:"link_mode,omitempty"`

	// Explicit single-layer relay circuit negotiation (secret rotating 32-bit CircuitIDs, +5B zero-MAC relay)
	CircuitID uint32 `json:"circuit_id,omitempty"`
	PeerPub   string `json:"peer_pub,omitempty"` // destination peer B (in Open/Ack) or origin peer A (in Bind)

	// PeerExchange (Gossip)
	Peers []GossipPeer `json:"peers,omitempty"`

	// Ping / Pong (latency measurement for auto link switching)
	PingID   uint64 `json:"ping_id,omitempty"`
	SentUnix int64  `json:"sent_unix_ns,omitempty"`

	// HolePunch coordination via relay (strict 1-hop: requester sets HolePunchRelayReq=true;
	// relay forwards with HolePunchForwarded=true & HolePunchRelayReq=false to guarantee loop freedom!)
	TargetPubKey       string `json:"target_pubkey,omitempty"`
	TargetEndpoint     string `json:"target_endpoint,omitempty"`
	HolePunchRelayReq  bool   `json:"hole_punch_relay_req,omitempty"`
	HolePunchForwarded bool   `json:"hole_punch_forwarded,omitempty"`
}

// GossipPeer advertises a known peer and its reachability/RTT for Peer Discovery & Relay path selection.
type GossipPeer struct {
	PublicKey          string   `json:"public_key"`
	PQKeyID            string   `json:"pq_key_id,omitempty"`
	IP                 string   `json:"ip,omitempty"`
	Hostname           string   `json:"hostname,omitempty"`
	ControlEndpoint    string   `json:"control_endpoint,omitempty"`
	ObservedWGEndpoint string   `json:"observed_wg_endpoint,omitempty"` // observed public ip:wg_port of this peer (from kernel `wg show`)
	WGSymmetricNAT     bool     `json:"wg_symmetric_nat,omitempty"`
	RawWGCap           bool     `json:"raw_wg_cap,omitempty"`
	LANEndpoints       []string `json:"lan_endpoints,omitempty"`
	WGPort             uint16   `json:"wg_port,omitempty"`
	DirectRTTMs        int64    `json:"direct_rtt_ms,omitempty"` // RTT from sender to this peer (>0 means sender can relay to it!)
	DirectReachable    bool     `json:"direct_reachable,omitempty"`
}

func encodeControlFrame(msg *ControlMsg) ([]byte, error) {
	b, err := json.Marshal(msg)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 1+len(b))
	out[0] = FrameControlJSON
	copy(out[1:], b)
	return out, nil
}

func encodeRelayFrame(tag byte, peerPub crypto.Key, payload []byte) []byte {
	out := make([]byte, 1+crypto.KeySize+len(payload))
	out[0] = tag
	copy(out[1:1+crypto.KeySize], peerPub[:])
	copy(out[1+crypto.KeySize:], payload)
	return out
}

func decodeRelayFrame(frame []byte) (tag byte, peerPub crypto.Key, payload []byte, err error) {
	if len(frame) < 1+crypto.KeySize {
		return 0, peerPub, nil, errors.New("short relay frame")
	}
	tag = frame[0]
	copy(peerPub[:], frame[1:1+crypto.KeySize])
	payload = frame[1+crypto.KeySize:]
	return tag, peerPub, payload, nil
}

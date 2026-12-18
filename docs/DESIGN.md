# `wg-mesh` Protocol & Architecture Design

## 1. Goals & Zero-Config Mesh Model

`wg-mesh` is a zero-configuration, self-organizing, post-quantum-authenticated WireGuard mesh daemon distributed as a single static Go binary (`CGO_ENABLED=0`, default overlay subnet `192.168.38.0/24`, WireGuard MTU `1376`).

Every node joins the mesh with only one shared 256-bit pre-shared key (`PSK`):

1. Generates a local Curve25519 WireGuard private key (`wireguard.conf`, `0600`) and a persistent Classic McEliece-348864f post-quantum static identity (`pq-static.key`, `0600`) under a `0700` state directory. Private keys never leave the host.
2. Discovers peers without any central coordinator via **BitTorrent Mainline DHT (BEP 5)**, **BitTorrent Trackers (UDP BEP 15 + HTTPS BEP 3)** with a daily rotating `info_hash`, **authenticated Gossip Peer Exchange**, and **LAN-first local discovery**.
3. Automatically selects the smallest free IPv4 address in the subnet (or uses `--ip`) and enforces a **First-Come, First-Served (FCFS)** immutable IP-to-public-key registry (`ip-registry.json`).
4. Authenticates every peer using a **1-RTT, single-MTU hybrid post-quantum handshake** (Classic McEliece-348864f + `sntrup761` + static & ephemeral X25519) and periodically rotates per-pair post-quantum WireGuard `PresharedKey` values directly into kernel WireGuard via initial `wg syncconf /dev/stdin` + steady-state incremental per-peer `wg set` (never writing ephemeral keys to disk and never clobbering kernel-roamed NAT/WSL2 endpoints).
5. Maintains **strictly single-layer data-plane encryption** with zero extra data-plane MAC overhead across all transport paths: native kernel WireGuard (`direct` `+0 B`), raw `direct-nat` (`0x0A`, `+1 B`), and circuit-gated zero-crypto raw `relay` (`0x0B -> 0x0C`, `+5 B` in-place rewrite with secret 120s-rotated 32-bit `CircuitID`s).

---

## 2. Cryptography & Key Isolation

### 2.1 PSK Domain-Separated Key Derivation

The master PSK is a 256-bit `crypto/rand` secret. Using keyed `BLAKE2s-256(key=PSK, msg=domain)` and `SHA-512` domain labels, `wg-mesh` derives isolated keys:

| Derived Material | Domain Tag | Size | Purpose |
|---|---|---|---|
| `InfoHashKey` / `ActiveInfoHashes` | `wg-mesh-v2:bt-infohash-rot:<subnet>` + UTC day epoch (`24h`, ±`2h` overlap) | 20 B | Daily rotating 160-bit hash with symmetric 2h pre-warm (`22:00-24:00 UTC`) + 2h grace (`00:00-02:00 UTC`) dual-announce overlap and `[prev, cur, next]` inbound matching (opt-out via `--static-infohash`) |
| `MAC1Key` | `wg-mesh-v1:mac1-key:<subnet>` | 32 B | Constant-time 16-byte `MAC1` packet authentication before expensive KEM/DH work |
| `NoisePSK` | `wg-mesh-v1:noise-psk:<subnet>` | 32 B | Mixed into control-plane handshake chaining key and transcript hash |
| `WGPresharedKey` | `wg-mesh-v1:wg-data-psk:<subnet>` | 32 B | Baseline fallback WireGuard PSK before per-pair PQ PSK is rotated in |

### 2.2 Control-Plane 1-RTT Single-MTU Post-Quantum Handshake

Suite: `PQWG_IKpsk2_sntrup761_mceliece348864f_25519_ChaChaPoly_SHA512` (v2, pure Go, zero CGO, DFR = 0):

- **32-byte Static Public Key Fingerprint (`PQKeyID`)**:
  ```text
  PQKeyID = SHA-512("wg-mesh-pq-static-v1:mceliece348864f:" || WGPub[32] || PK_mceliece[261120])[:32]
  ```
  All configuration (`--peer-pq-key <ip>=<32B>`) and the immutable registry (`ip-registry.json`) stay within **32 bytes** (44-char Base64). Verified peer McEliece public keys (`261,120 B`) are atomically cached under `<StateDir>/pq-pk-cache/<hex(PQKeyID)>.pk` (`0600`).

- **Phase 0 — Isolated Cold-Start Public Key Bootstrap (first contact only when peer PK is not cached)**:
  1. `PacketPQBootstrapInit (0x05, 1303 B)` / `PacketPQBootstrapResp (0x06, 1188 B)`: 1-RTT PSK + ephemeral `sntrup761` + ephemeral & static `X25519` (`ee`, `es`, `se`, `ss`) authenticated bootstrap channel. All Phase 0 state is isolated in a bounded `bootSessions` table (max 32 sessions, max 8 concurrent 261 KB transfers, 2m hard lifetime) and **never** mutates live `peerState` or WireGuard config.
  2. Upper-layer reliable chunked transfer (`FramePQPubKeyReq 0x16`, `FramePQPubKeyChunk 0x17` <= 1100 B/chunk, `FramePQPubKeyAck 0x18`) transmits the `261,120 B` Classic McEliece public key, verifies its 32-byte `PQKeyID` in constant time (and checks any `--peer-pq-key` pin before accepting), persists it atomically (`0600`), and upgrades immediately to Phase 1.

- **Phase 1 — Steady-State 1-RTT Single-MTU Handshake & Periodic Rekey (default every 10m)**:
  ```text
  Msg 1 (Type 0x07, I -> R, 1367 B / 1429 B relayed <= 1444 B):
    [1B Type][4B SenderIdx][1158B sntrup761_epk][32B X25519_epk][96B McEliece_ct_R][60B AEAD(InitPQID||TAI64N)][16B MAC1]
  Msg 2 (Type 0x08, R -> I, 1220 B <= 1232 B IPv6 min MTU):
    [1B Type][4B SenderIdx][4B RecvIdx][1039B sntrup761_ect][32B X25519_epk][124B AEAD(McEliece_ct_I||TAI64N)][16B MAC1]
  Hint  (Type 0x09, R -> I, 53 B): notifies initiator if responder lacks cached PK to trigger Phase 0 (verified against pending handshake & rate-limited)
  Data  (Type 0x04, I <-> R): [4B ReceiverIdx][8B Counter][ChaCha20-Poly1305 AEAD(Frame)]
  ```
  - **Hybrid Classical + Post-Quantum Ownership Proof (0 extra wire bytes)**: Both Phase 0 and Phase 1 mix static X25519 DH (`esX`, `seX`, `ssX`) and bind `senderIdx`/`receiverIdx` into the transcript hash `h`, ensuring cryptographic proof of WireGuard static key ownership even if McEliece were ever weakened.
  - **Two-phase responder & initiator `WGPairPSK` activation**: the responder stages the new session (`pendingConfirm=true`) until receiving the initiator's first authenticated transport packet; the initiator similarly stages `pendingWGPairPSK` until receiving an authenticated reply on the new session index, eliminating asymmetric WireGuard PSK split-brain on packet loss.
  - **Per-pair Post-Quantum `WGPairPSK` (Memory-Only)**: derived via `SHA-512` HKDF from `PSK + Classic McEliece (both directions) + static/ephemeral X25519 + ephemeral sntrup761` and rotated live every ~10m (with deterministic per-peer stagger) by the lexicographically smaller `PQKeyID`, with automatic PSK resync if kernel WireGuard handshake goes stale (>3m30s) while control is healthy. Applied solely via stdin (`wg syncconf` / incremental `wg set`); never written to `wireguard.conf` on disk.

- **Security Properties**:
  - **Stealth / Zero Oracle**: constant-time `MAC1` check runs before any KEM/DH work; invalid or unauthenticated packets are silently dropped.
  - **Replay & Lifetime Protection**: `TAI64N` ±120s handshake window, 5-minute ephemeral key deduplication (`> 2×` timestamp window), strictly monotonic per-peer handshake timestamps, 10-minute hard session lifetime & `2^60` nonce ceiling, and an RFC 6479 **2048-packet** sliding replay window (`[32]uint64`) on transport data.
  - **Isolated Bounded Worker Pools**: KEM/DH handshakes, DHT packets (`defer recover()`), and external discovery probes run in isolated bounded queues with rate limiting so neither the UDP read loop nor authenticated control traffic can be starved or crashed.

---

## 3. Packet Multiplexing on Control Port (`UDP 51821`)

All control, discovery, and fallback data-plane framing shares a single UDP port (`51821`) with disjoint first-byte dispatch:

| First Byte | Protocol / Purpose |
|---|---|
| `'d'` (`0x64`) | BitTorrent Mainline DHT (BEP 5, strict depth/size-bounded bencode, pending tx/source validation, rotating HMAC tokens) |
| `0x04` | Encrypted control-plane transport frames (register, ping/pong, gossip, hole-punch, link-hint, PK sync) |
| `0x05` – `0x06` | PQ Phase 0 isolated bootstrap handshake (PSK + ephemeral `sntrup761` + ephemeral & static `X25519`) |
| `0x07` – `0x09` | PQ Phase 1 1-RTT single-MTU hybrid handshake & cache-miss hint |
| `0x0A` | **Single-layer raw `direct-nat` WireGuard** (`+1 B` header, zero double encryption, zero control-plane state mutation) |
| `0x0B` / `0x0C` | **Single-layer raw `relay` WireGuard** (`+5 B`: `[1B][4B secret rotating CircuitID]`, explicit encrypted circuit state machine + strict `src IP:Port` binding, in-place rewrite) |

---

## 4. Discovery & FCFS Immutable IP Registry

1. **Multi-layer Decentralized Discovery**:
   - **BitTorrent Mainline DHT (BEP 5)** + **Public UDP/HTTPS Trackers (BEP 15 / BEP 3)** (no default plaintext HTTP trackers, generic client identity, bypassing `HTTP_PROXY`, rejecting private/loopback/multicast external discovery results by default, with adaptive backoff to 5m when the mesh is healthy and stale Symmetric-NAT port suppression).
   - **Batched Gossip Peer Exchange** (chunked to <= 3 peers per frame so encrypted payloads remain <= 1184 B with zero IP fragmentation; strict IPv4 endpoint and hostname validation).
   - **LAN-First Discovery & Authenticated LAN Beacon**: nodes advertise physical RFC1918 interface addresses (plus optional `--extra-lan-ip` for WSL2/containers, excluding virtual/tunnel interfaces, the mesh subnet, and any `--exclude-lan-subnet` CIDRs), transmit 30-byte SHA-512 MAC1-authenticated IPv4 multicast/broadcast LAN beacons (`239.255.77.77:51899`, `--lan-discovery`), accelerate LAN probing for peers sharing the same public egress IP while always preserving public WAN relay fallback (safe under CGNAT / AP isolation), and protect healthy LAN direct links from being downgraded by Wi-Fi bufferbloat jitter.

2. **Immutable FCFS IP Registry (`ip-registry.json`)**:
   - Each IP in the subnet can only be claimed once by the first authenticated `(PublicKey, PQKeyID)` (validated against `--peer-pq-key` pins on every registration).
   - The owner may dynamically update endpoints when roaming, while any hijack attempt by another key is rejected (`register_reject`) and logged without overwriting `wireguard.conf`.
   - Strict hostname (`^[a-zA-Z0-9._-]{1,63}$`), interface name, and `netip.ParseAddrPort` validation at both registry and `wireguard.conf` rendering layers prevents INI configuration injection.
   - New nodes wait `--discovery-wait` (default `5s`, converging early on first peer ack), pick the smallest free IP (with per-peer TTL and quorum protection against single-peer `OccupiedIPs` poisoning), and automatically re-select on concurrent collision unless `--strict-ip` is set.

---

## 5. Single-Layer Data Plane, NAT Traversal & Auto Link Switching

`wg-mesh` avoids double encryption and per-packet data-plane MAC overhead on every path while gating relay forwarding with an explicit encrypted circuit state machine:

1. **Native Kernel WireGuard (`direct`, 0 B overhead)**:
   - Used for LAN-to-LAN, public-to-public, **public-to-NAT passive roaming** (public node omits unreachable `<nat_ip>:51820` in `wireguard.conf` and lets kernel WireGuard roam to the NAT's real source port), and **Cone-NAT-to-Cone-NAT `:51820` hole punching** (public peers report each peer's observed `:51820` external mapping with TTL decay; multiple observers classify Cone vs Symmetric NAT automatically).
2. **Raw Control-Port Multiplexed WireGuard (`direct-nat`, +1 B overhead, 0 double crypto)**:
   - When `:51820` cannot traverse a strict/symmetric NAT directly but `:51821` is already punched, kernel WireGuard traffic is bridged via a per-peer loopback socket (`127.0.0.1:<port>`, strictly enforcing `src.IP.IsLoopback() && src.Port == localWGPort`) as `0x0A || <raw WG datagram>`.
   - `0x0A` reception requires an active direct peer session in `addrToPub` and **never mutates** link-switching control state or `lastSeen` (inner kernel WireGuard performs full AEAD authentication); peer mode transitions are signaled exclusively via authenticated `MsgLinkHint` inside encrypted `0x04` control frames.
3. **Circuit-Gated Zero-Crypto Raw Relay (`relay`, +5 B overhead, 0 data-plane crypto/MAC)**:
   - Relays deny all `0x0B` forwarding by default. To relay `A -> R -> B`, peer `A` explicitly requests/refreshes a relay circuit via encrypted `MsgRelayCircuitOpen`; relay `R` allocates cryptographically random, non-colliding, 120s-rotated 32-bit `fwdCircuitID` and `dlvCircuitID` values, sends `MsgRelayCircuitBind` over encrypted control to `B`, and returns `MsgRelayCircuitAck` over encrypted control to `A` (with a 20s dual-ID rotation grace window so in-flight packets never drop).
   - On `0x0B || fwdCircuitID[4] || <raw WG>`, relay `R` verifies BOTH that `fwdCircuitID` matches an active circuit AND that `src IP:Port` equals `A`'s live authenticated direct session address (rotating circuits immediately on burst invalid guesses), then rewrites the 5-byte header in-place (`0x0C || dlvCircuitID[4]`, zero allocation, zero crypto) and forwards to `B`. On receipt, `B` verifies both `R`'s exact `src IP:Port` and bound `dlvCircuitID`, never mutates control state, and injects the payload into kernel WireGuard for full AEAD verification.
   - MTU `1376` (16B WG-aligned): `1376 + 32 (WG) + 5 (0x0B/0x0C) + 28 (outer IP/UDP) = 1441 B <= 1450/1492 B` (PPPoE/cellular safe, zero fragmentation).
4. **Adaptive Hysteresis Link Switching**:
   - Periodic encrypted control probes (`--probe-interval`, default `4s`) measure direct EWMA RTT, verify kernel `wg show <iface> dump` handshake freshness, prefer public non-NAT relays over NAT relays, immediately fail over from dead relays, and use strict 1-hop rate-limited hole-punch signaling (`HolePunchRelayReq` / `HolePunchForwarded`) to recover back to direct paths without packet storms or flapping.
5. **NAT Conntrack Blackhole Self-Healing & WireGuard ListenPort Rotation**:
   - When a NAT-behind node's upstream public egress IP drifts (e.g., cellular/broadband reconnect or Android/router MASQUERADE), periodic control/keepalive packets (`4s`/`10s`/`25s << 120s`) keep renewing the stale `[ASSURED]` `nf_conntrack` entry pinned to the old SNAT IP, creating a permanent UDP blackhole on static control/WG ports.
   - After 25s of complete direct control silence (`healthyDirectPeers == 0`), eligible NAT nodes (no local public IPv4 and `--static-port` not set) run a simultaneous **A/B canary probe**: Probe A sends a fresh PQ handshake on the existing UDP socket while Probe B sends an authenticated PQ handshake from a new ephemeral `:0` UDP socket to up to 3 bootstrap/WAN peers.
   - **Only** when the canary socket receives a cryptographically authenticated reply while the existing socket remains completely silent (including a 250ms grace window) does `wg-mesh` atomically swap `e.udpConn` (`atomic.Pointer[net.UDPConn]`), migrate `udpReadLoop`, update DHT/Tracker/LANBeacon ports, install the authenticated canary session for `<1s` recovery, and rotate the kernel WireGuard `ListenPort` (`wg set <iface> listen-port 0`, keeping `RelayProxyManager`'s strict loopback port check in sync). Public egress IP changes reported via `ObservedAddress` also proactively rotate `ListenPort` and clear stale external WG endpoint observations. Fixed public / 1:1 EIP bootstrap servers can opt out explicitly with `--static-port` (and hosts with a direct public IPv4 opt out automatically).

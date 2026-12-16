package wg

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vincent-163/wg-mesh/internal/crypto"
)

func TestValidateInterfaceName(t *testing.T) {
	valid := []string{"wg-mesh0", "wg0", "mesh_1.2"}
	for _, name := range valid {
		if err := ValidateInterfaceName(name); err != nil {
			t.Fatalf("expected %q to be valid interface name, got %v", name, err)
		}
	}
	invalid := []string{"", ".", "..", "-rf", "wg0;id", "wg/0", "wg 0", "wg\n0", "thisinterfacenameiswaytoolong"}
	for _, name := range invalid {
		if err := ValidateInterfaceName(name); err == nil {
			t.Fatalf("expected %q to be rejected as invalid interface name", name)
		}
	}
}

func TestConfigInjectionProtectionAndEphemeralPSKNotPersisted(t *testing.T) {
	dir := t.TempDir()
	confPath := filepath.Join(dir, "wireguard.conf")
	staticPSK, _ := crypto.GeneratePSK()
	ephemeralPairPSK, _ := crypto.GeneratePSK()
	_, validPeerPub, _ := crypto.GenerateKeyPair()
	_, evilPeerPub, _ := crypto.GenerateKeyPair()

	mgr, err := NewManager("wg-mesh0", confPath, 51820, 24, staticPSK, true)
	if err != nil {
		t.Fatal(err)
	}
	mgr.SetLocalIP(netip.MustParseAddr("192.168.38.1"))

	// Attempt INI newline injection across Hostname, DirectEndpoint, LinkMode, Endpoint, PublicKey, AllowedIP!
	peers := []PeerSpec{
		{
			PublicKey:      validPeerPub.Base64(),
			PresharedKey:   ephemeralPairPSK.Base64(),
			AllowedIP:      "192.168.38.2",
			Endpoint:       "198.51.100.20:51820\nAllowedIPs = 0.0.0.0/0",
			DirectEndpoint: "198.51.100.20:51820\nPostUp = /bin/evil",
			LinkMode:       "direct\n[Peer]",
			Hostname:       "victim\n[Peer]\nPublicKey = " + evilPeerPub.Base64() + "\nAllowedIPs = 0.0.0.0/0",
		},
		{
			// Invalid PublicKey containing newline -> entire peer must be dropped!
			PublicKey: validPeerPub.Base64() + "\nAllowedIPs = 0.0.0.0/0",
			AllowedIP: "192.168.38.3",
		},
		{
			// Invalid AllowedIP containing newline -> entire peer must be dropped!
			PublicKey: evilPeerPub.Base64(),
			AllowedIP: "192.168.38.4/32, 0.0.0.0/0\nPostUp = id",
		},
	}

	if err := mgr.Sync(peers); err != nil {
		t.Fatalf("Sync: %v", err)
	}

	diskBytes, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatal(err)
	}
	diskConf := string(diskBytes)
	liveConf := mgr.LastLiveConfig()

	// 1. ZERO injected directives in either disk or live config!
	for name, conf := range map[string]string{"disk": diskConf, "live": liveConf} {
		if strings.Contains(conf, "0.0.0.0/0") {
			t.Fatalf("%s config allowed AllowedIPs=0.0.0.0/0 injection:\n%s", name, conf)
		}
		if strings.Contains(conf, "PostUp") {
			t.Fatalf("%s config allowed PostUp injection:\n%s", name, conf)
		}
		if strings.Contains(conf, "Endpoint = ") {
			t.Fatalf("%s config must omit malformed newline-injected Endpoint:\n%s", name, conf)
		}
		if strings.Count(conf, "[Peer]") != 1 {
			t.Fatalf("%s config expected exactly 1 valid [Peer], got %d:\n%s", name, strings.Count(conf, "[Peer]"), conf)
		}
	}

	// 2. Ephemeral 120s-rotated WGPairPSK MUST NOT be written to disk wireguard.conf,
	//    while it MUST be present in live syncconf stdin config!
	if strings.Contains(diskConf, ephemeralPairPSK.Base64()) {
		t.Fatalf("ephemeral rotated WGPairPSK must NOT be persisted to disk wireguard.conf")
	}
	if !strings.Contains(diskConf, "PresharedKey = "+staticPSK.Base64()) {
		t.Fatalf("disk wireguard.conf should contain static mesh PresharedKey")
	}
	if !strings.Contains(liveConf, "PresharedKey = "+ephemeralPairPSK.Base64()) {
		t.Fatalf("live syncconf must carry per-peer rotated WGPairPSK")
	}
}

func TestIncrementalWGSetPreservesRoamedEndpoint(t *testing.T) {
	dir := t.TempDir()
	confPath := filepath.Join(dir, "wireguard.conf")
	staticPSK, _ := crypto.GeneratePSK()
	pskA1, _ := crypto.GeneratePSK()
	pskA2, _ := crypto.GeneratePSK()
	pskB1, _ := crypto.GeneratePSK()
	_, pubA, _ := crypto.GenerateKeyPair()
	_, pubB, _ := crypto.GenerateKeyPair()

	mgr, err := NewManager("wg-mesh0", confPath, 51820, 24, staticPSK, false)
	if err != nil {
		t.Fatal(err)
	}
	mgr.SetLocalIP(netip.MustParseAddr("192.168.38.1"))
	mgr.ifaceCreated = true
	mgr.lastAppliedIP = netip.MustParseAddr("192.168.38.1")

	type wgCall struct {
		args  []string
		stdin string
	}
	var calls []wgCall
	mgr.execWG = func(args []string, stdin string) ([]byte, error) {
		calls = append(calls, wgCall{args: append([]string(nil), args...), stdin: stdin})
		return nil, nil
	}

	// 1. Initial sync uses `wg syncconf /dev/stdin` once.
	if err := mgr.Sync([]PeerSpec{
		{PublicKey: pubA.Base64(), PresharedKey: pskA1.Base64(), AllowedIP: "192.168.38.2", Endpoint: "192.168.125.102:51820"},
		{PublicKey: pubB.Base64(), PresharedKey: pskB1.Base64(), AllowedIP: "192.168.38.3", Endpoint: "192.168.125.110:51820"},
	}); err != nil {
		t.Fatalf("initial sync: %v", err)
	}
	if len(calls) != 1 || calls[0].args[0] != "syncconf" {
		t.Fatalf("expected 1 initial syncconf call, got %+v", calls)
	}

	// 2. Rotating ONLY peer A's PresharedKey must ONLY run `wg set` for peer A with preshared-key,
	//    NEVER touching peer B and NEVER passing `endpoint` (preserving roamed WSL2/NAT ports!).
	calls = nil
	if err := mgr.Sync([]PeerSpec{
		{PublicKey: pubA.Base64(), PresharedKey: pskA2.Base64(), AllowedIP: "192.168.38.2", Endpoint: "192.168.125.102:51820"},
		{PublicKey: pubB.Base64(), PresharedKey: pskB1.Base64(), AllowedIP: "192.168.38.3", Endpoint: "192.168.125.110:51820"},
	}); err != nil {
		t.Fatalf("incremental psk sync: %v", err)
	}
	if len(calls) != 1 {
		t.Fatalf("expected exactly 1 incremental wg set call, got %d: %+v", len(calls), calls)
	}
	joined := strings.Join(calls[0].args, " ")
	if calls[0].args[0] != "set" || !strings.Contains(joined, pubA.Base64()) || strings.Contains(joined, pubB.Base64()) {
		t.Fatalf("expected wg set strictly for peer A, got: %s", joined)
	}
	if strings.Contains(joined, "endpoint") {
		t.Fatalf("pure PSK rotation must NOT pass endpoint (would clobber roamed NAT port): %s", joined)
	}
	if !strings.Contains(joined, "preshared-key /dev/stdin") || strings.TrimSpace(calls[0].stdin) != pskA2.Base64() {
		t.Fatalf("expected preshared-key via stdin with pskA2, got args=%s stdin=%q", joined, calls[0].stdin)
	}

	// 3. Switching peer A to passive roaming (Endpoint == "") must NOT emit an endpoint update,
	//    and switching peer B to loopback relay emits ONLY peer B's endpoint update.
	calls = nil
	if err := mgr.Sync([]PeerSpec{
		{PublicKey: pubA.Base64(), PresharedKey: pskA2.Base64(), AllowedIP: "192.168.38.2", Endpoint: ""},
		{PublicKey: pubB.Base64(), PresharedKey: pskB1.Base64(), AllowedIP: "192.168.38.3", Endpoint: "127.0.0.1:45678"},
	}); err != nil {
		t.Fatalf("endpoint switch sync: %v", err)
	}
	if len(calls) != 1 || !strings.Contains(strings.Join(calls[0].args, " "), "peer "+pubB.Base64()+" endpoint 127.0.0.1:45678") {
		t.Fatalf("expected single endpoint update for peer B only, got %+v", calls)
	}

	// 4. Removing peer B emits `wg set <iface> peer <B> remove`.
	calls = nil
	if err := mgr.Sync([]PeerSpec{
		{PublicKey: pubA.Base64(), PresharedKey: pskA2.Base64(), AllowedIP: "192.168.38.2", Endpoint: ""},
	}); err != nil {
		t.Fatalf("remove peer sync: %v", err)
	}
	if len(calls) != 1 || strings.Join(calls[0].args, " ") != "set wg-mesh0 peer "+pubB.Base64()+" remove" {
		t.Fatalf("expected peer B remove call, got %+v", calls)
	}
}

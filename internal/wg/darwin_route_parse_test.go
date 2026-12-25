package wg

import "testing"

func TestParseDarwinRouteGetInterface(t *testing.T) {
	sample := `   route to: 192.168.38.0
destination: 192.168.38.0
       mask: 255.255.255.0
  interface: utun4
      flags: <UP,DONE,STATIC,PRCLONING>
`
	ifName, ok := parseDarwinRouteGetInterface(sample)
	if !ok || ifName != "utun4" {
		t.Fatalf("parse interface: got %q ok=%v", ifName, ok)
	}
	if _, ok := parseDarwinRouteGetInterface("no interface here\n"); ok {
		t.Fatal("expected miss")
	}
}
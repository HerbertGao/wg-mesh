//go:build darwin

package wg

import "testing"

func TestNormalizeDarwinTunName(t *testing.T) {
	cases := map[string]string{
		"utun":      "utun",
		"utun0":     "utun0",
		"utun12":    "utun12",
		"wg-mesh0":  "utun",
		"wg-mesh37": "utun",
		"utunX":     "utun",
		"":          "utun",
	}
	for in, want := range cases {
		if got := normalizeDarwinTunName(in); got != want {
			t.Fatalf("normalizeDarwinTunName(%q) = %q, want %q", in, got, want)
		}
	}
}

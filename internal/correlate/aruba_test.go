package correlate

import (
	"testing"

	"github.com/Bestbow35/rackward/internal/model"
)

// Three access points that report no wired port of their own, on a switch that
// reports LLDP: each cable lands on the right switch port whatever form the
// access point's port ID takes, with Wi-Fi clients behind the same port.
func TestAPUplinksFromSwitchLLDP(t *testing.T) {
	aps := snap("iap", "snmp")
	for i, n := range []string{"ap-1", "ap-2", "ap-3"} {
		aps.dev(model.Device{Key: n, Kind: model.KindAP, Name: n, MACs: []string{mac(0x11 + i)}})
	}
	r := run(t, aps, recordedSNMP(t, "sw", "synthetic-ap-switch"))
	wantLinks(t, r,
		"sw-poe-01:g2-ap-1:? lldp 80",
		"sw-poe-01:g3-ap-2:? lldp 80",
		"sw-poe-01:g5-ap-3:? lldp 80")
}

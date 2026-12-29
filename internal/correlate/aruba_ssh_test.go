package correlate

import (
	"testing"

	"github.com/Bestbow35/rackward/internal/collector"
	"github.com/Bestbow35/rackward/internal/collector/aruba"
	"github.com/Bestbow35/rackward/internal/model"
)

func arubaSSH(t *testing.T) *sb {
	t.Helper()
	raw, err := collector.ReadRaw("../../testdata/aruba_ssh/synthetic-8.13")
	if err != nil {
		t.Fatal(err)
	}
	s, err := aruba.Parse("iap-ssh", raw)
	if err != nil {
		t.Fatal(err)
	}
	return &sb{s}
}

// What each access point says over SSH is enough for its own cable, also when
// the router lists no neighbours; with both sides the cable is certain.
func TestArubaCablesOverSSH(t *testing.T) {
	quiet := routerOS(t, map[string]string{"ip/neighbor.json": "[]"})
	r := run(t, arubaSSH(t), quiet)
	wantLinks(t, r,
		"router-1:ether2-ap-attic:eth0 lldp 80",
		"router-1:ether4-ap-hall  (1):eth0 lldp 80",
		"router-1:ether7-ap-office:eth0 lldp 80")
	noSuggestions(t, r)

	// A router that doesn't list the VLANs it announces.
	wantLinks(t, run(t, arubaSSH(t), routerOS(t, map[string]string{"ip/neighbor.json": "[]", "interface.json": `[
		{"name":"ether2","default-name":"ether2","type":"ether","mac-address":"02:00:00:00:05:01","running":"true"},
		{"name":"ether4","default-name":"ether4","type":"ether","mac-address":"02:00:00:00:05:03","running":"true"},
		{"name":"ether7","default-name":"ether7","type":"ether","mac-address":"02:00:00:00:05:06","running":"true"}]`})),
		"router-1:ether2-ap-attic:eth0 lldp 80",
		"router-1:ether4-ap-hall  (1):eth0 lldp 80",
		"router-1:ether7-ap-office:eth0 lldp 80")

	// The same access points over SNMP as well: one device and one port each,
	// and the conductor's port keeps the speed only SNMP has.
	snmpToo := recordedSNMP(t, "iap", "synthetic-aruba-instant")
	for i := range snmpToo.s.Devices {
		for _, d := range arubaSSH(t).s.Devices {
			if d.Serial[len(d.Serial)-1] == snmpToo.s.Devices[i].Serial[len(snmpToo.s.Devices[i].Serial)-1] && snmpToo.s.Devices[i].Kind == model.KindAP {
				snmpToo.s.Devices[i].Serial = d.Serial
			}
		}
	}
	for _, order := range [][]*sb{{arubaSSH(t), snmpToo, routerOS(t, nil)}, {snmpToo, arubaSSH(t), routerOS(t, nil)}} {
		r = run(t, order...)
		wantLinks(t, r,
			"router-1:ether2-ap-01:eth0 lldp 100",
			"router-1:ether4-ap-02:eth0 lldp 100",
			"router-1:ether7-ap-03:eth0 lldp 100")
		noSuggestions(t, r)
		n := 0
		for _, i := range r.Interfaces {
			if i.Name != "eth0" {
				continue
			}
			n++
			if d := r.Device(i.DeviceID); d.Name == "ap-01" && i.SpeedMbps != 1000 {
				t.Errorf("the conductor's port lost its speed: %+v", i)
			}
		}
		if n != 3 {
			t.Errorf("%d eth0, want 3", n)
		}
	}
}

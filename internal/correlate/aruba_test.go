package correlate

import (
	"strings"
	"testing"

	"github.com/Bestbow35/rackward/internal/collector"
	"github.com/Bestbow35/rackward/internal/collector/snmp"
	"github.com/Bestbow35/rackward/internal/model"
)

// editedSNMP is recordedSNMP after change edited the walk.
func editedSNMP(t *testing.T, name, dir string, change func(snmp.Walk)) *sb {
	t.Helper()
	raw, err := collector.ReadRaw("../../testdata/snmp/" + dir)
	if err != nil {
		t.Fatal(err)
	}
	w, err := snmp.ParseWalk(raw[snmp.WalkFile])
	if err != nil {
		t.Fatal(err)
	}
	change(w)
	raw[snmp.WalkFile] = w.Encode()
	s, err := snmp.Parse(name, raw)
	if err != nil {
		t.Fatal(err)
	}
	return &sb{s}
}

func text(s string) snmp.Value { return snmp.Value{Type: 's', Bytes: []byte(s)} }

func noSuggestions(t *testing.T, r *Result) {
	t.Helper()
	if len(r.Suggestions) != 0 || len(r.Unresolved) != 0 || len(r.Notes) != 0 {
		t.Errorf("suggestions %+v, unresolved %+v, notes %q", r.Suggestions, r.Unresolved, r.Notes)
	}
}

// An Aruba Instant cluster read at its virtual controller, and the switch its
// access points are plugged into (both SYNTHETIC). Only the conductor's ports
// are known; every cable still lands on the right switch port, whatever form
// the access point's port ID takes and with Wi-Fi clients behind that port.
func TestArubaUplinksFromSwitch(t *testing.T) {
	r := run(t, recordedSNMP(t, "iap", "synthetic-aruba-instant"), recordedSNMP(t, "sw", "synthetic-ap-switch"))
	wantLinks(t, r,
		"sw-poe-01:g2-ap-01:eth0 lldp 80",
		"sw-poe-01:g3-ap-02:? lldp 80",
		"sw-poe-01:g5-ap-03:? lldp 80")
	noSuggestions(t, r)
}

// The port ID is only a MAC, which the conductor's eth0 and its bridge BR0
// share: the cable is in eth0.
func TestArubaUplinkPortByMACOnly(t *testing.T) {
	sw := editedSNMP(t, "sw", "synthetic-ap-switch", func(w snmp.Walk) {
		w[".1.0.8802.1.1.2.1.4.1.1.8.0.2.1"] = text("")
	})
	r := run(t, recordedSNMP(t, "iap", "synthetic-aruba-instant"), sw)
	if got := strings.Join(linkStr(r), "\n"); !strings.Contains(got, "sw-poe-01:g2-ap-01:eth0 lldp 80") {
		t.Errorf("links:\n%s", got)
	}
}

// An access point that serves LLDP-MIB itself (unconfirmed)
// agrees with the switch: the same cable, seen from both ends. Without LLDP
// on the switch, its own report is enough for its own cable.
func TestArubaUplinkFromAccessPoint(t *testing.T) {
	iap := func() *sb {
		return editedSNMP(t, "iap", "synthetic-aruba-instant", func(w snmp.Walk) {
			const loc, rem = ".1.0.8802.1.1.2.1.3.7.1.", ".1.0.8802.1.1.2.1.4.1.1."
			w[loc+"2.1"], w[loc+"3.1"] = snmp.Value{Type: 'i', Int: 5}, text("eth0")
			w[rem+"4.0.1.1"] = snmp.Value{Type: 'i', Int: 4}
			w[rem+"5.0.1.1"] = snmp.Value{Type: 'x', Bytes: []byte{2, 0, 0, 0, 1, 0}}
			w[rem+"6.0.1.1"], w[rem+"7.0.1.1"] = snmp.Value{Type: 'i', Int: 5}, text("g2")
			w[rem+"9.0.1.1"] = text("sw-poe-01")
		})
	}
	r := run(t, iap(), recordedSNMP(t, "sw", "synthetic-ap-switch"))
	wantLinks(t, r,
		"sw-poe-01:g2-ap-01:eth0 lldp 100",
		"sw-poe-01:g3-ap-02:? lldp 80",
		"sw-poe-01:g5-ap-03:? lldp 80")

	quiet := editedSNMP(t, "sw", "synthetic-ap-switch", func(w snmp.Walk) {
		for k := range w {
			if strings.HasPrefix(k, ".1.0.8802.1.1.2.1.4.") {
				delete(w, k)
			}
		}
	})
	r = run(t, iap(), quiet)
	if got := strings.Join(linkStr(r), "\n"); !strings.Contains(got, "sw-poe-01:g2-ap-01:eth0 lldp 80") {
		t.Errorf("links:\n%s", got)
	}
}

// Instant can serve a MAC table on a bridge port that no ifIndex belongs to
// (seen in LibreNMS's 8.4 capture). It holds Wi-Fi clients and the network
// behind the uplink, so it is no evidence of a cable.
func TestArubaMACTableMakesNoCable(t *testing.T) {
	iap := editedSNMP(t, "iap", "synthetic-aruba-instant", func(w snmp.Walk) {
		w[".1.3.6.1.2.1.17.7.1.2.2.1.2.1.2.0.0.0.3.1"] = snmp.Value{Type: 'i', Int: 1}
	})
	laptop := snap("other", "unifi").dev(model.Device{Key: "laptop", Name: "laptop", MACs: []string{"02:00:00:00:03:01"}})
	r := run(t, iap, laptop, recordedSNMP(t, "sw", "synthetic-ap-switch"))
	wantLinks(t, r,
		"sw-poe-01:g2-ap-01:eth0 lldp 80",
		"sw-poe-01:g3-ap-02:? lldp 80",
		"sw-poe-01:g5-ap-03:? lldp 80")
	if r.Interface("iap/ap:02:00:00:00:31:01", "BridgePort1") != nil {
		t.Error("the access point got a port it doesn't have")
	}
	noSuggestions(t, r)
}

// routerOS is a RouterOS router with the access points of the fixture on
// ether2, ether4 and ether7 and a bridge with VLANs over them. What the access
// points see of it follows "show ap debug lldp neighbor" on AP-515s with Instant
// 8.13 behind RouterOS 7.24; ip/neighbor is hand-written (SYNTHETIC).
// How ip/neighbor orders its interfaces isn't confirmed, so both orders are here.
func routerOS(t *testing.T, extra map[string]string) *sb {
	t.Helper()
	raw := collector.Raw{
		"system/identity.json": []byte(`{"name":"router-1"}`),
		"interface.json": []byte(`[
			{"name":"bridge","type":"bridge","mac-address":"02:00:00:00:05:01","running":"true"},
			{"name":"ether1","default-name":"ether1","type":"ether","mac-address":"02:00:00:00:05:00","running":"true"},
			{"name":"ether2","default-name":"ether2","type":"ether","mac-address":"02:00:00:00:05:01","running":"true"},
			{"name":"ether4","default-name":"ether4","type":"ether","mac-address":"02:00:00:00:05:03","running":"true"},
			{"name":"ether7","default-name":"ether7","type":"ether","mac-address":"02:00:00:00:05:06","running":"true"},
			{"name":"vlan10","type":"vlan","mac-address":"02:00:00:00:05:01","running":"true"},
			{"name":"vlan20","type":"vlan","mac-address":"02:00:00:00:05:01","running":"true"}]`),
		"ip/neighbor.json": []byte(`[
			{"interface":"ether2,bridge","mac-address":"02:00:00:00:31:01","identity":"ap-01","interface-name":"eth0","address4":"10.0.0.21","discovered-by":"lldp"},
			{"interface":"bridge,ether4","mac-address":"02:00:00:00:31:02","identity":"ap-02","interface-name":"bond0","address4":"10.0.0.22","discovered-by":"lldp"},
			{"interface":"vlan20","mac-address":"02:00:00:00:31:03","identity":"ap-03","interface-name":"eth0","address4":"10.0.0.23","discovered-by":"lldp"},
			{"interface":"ether7,bridge","mac-address":"02:00:00:00:31:03","identity":"ap-03","interface-name":"eth0","address4":"10.0.0.23","discovered-by":"lldp"}]`),
	}
	for k, v := range extra {
		raw[k] = []byte(v)
	}
	p, ok := collector.ParserFor("mikrotik")
	if !ok {
		t.Fatal("no mikrotik parser")
	}
	s, err := p("router", raw)
	if err != nil {
		t.Fatal(err)
	}
	return &sb{s}
}

func TestArubaUplinksFromRouterOS(t *testing.T) {
	r := run(t, recordedSNMP(t, "iap", "synthetic-aruba-instant"), routerOS(t, nil))
	wantLinks(t, r,
		"router-1:ether2-ap-01:eth0 lldp 80",
		"router-1:ether4-ap-02:? lldp 80",
		"router-1:ether7-ap-03:? lldp 80")
	noSuggestions(t, r)

	// The access point's side: the router once per VLAN and once for the port,
	// in the order the access point really listed them. The port is the cable.
	iap := editedSNMP(t, "iap", "synthetic-aruba-instant", func(w snmp.Walk) {
		const loc, rem = ".1.0.8802.1.1.2.1.3.7.1.", ".1.0.8802.1.1.2.1.4.1.1."
		w[loc+"2.1"], w[loc+"3.1"] = snmp.Value{Type: 'i', Int: 5}, text("eth0")
		for i, p := range [][2]string{{"vlan20", "vlan20"}, {"vlan10", "vlan10"}, {"ether2", "bridge/ether2"}} {
			at := ".0.1." + string(rune('1'+i))
			w[rem+"4"+at] = snmp.Value{Type: 'i', Int: 4}
			w[rem+"5"+at] = snmp.Value{Type: 'x', Bytes: []byte{2, 0, 0, 0, 5, 1}}
			w[rem+"6"+at], w[rem+"7"+at] = snmp.Value{Type: 'i', Int: 5}, text(p[0])
			w[rem+"8"+at], w[rem+"9"+at] = text(p[1]), text("router-1")
		}
	})
	quiet := routerOS(t, map[string]string{"ip/neighbor.json": "[]"})
	wantLinks(t, run(t, iap, quiet), "router-1:ether2-ap-01:eth0 lldp 80")
	wantLinks(t, run(t, iap, routerOS(t, nil)),
		"router-1:ether2-ap-01:eth0 lldp 100",
		"router-1:ether4-ap-02:? lldp 80",
		"router-1:ether7-ap-03:? lldp 80")
}

// The recorded cluster (AP-515, Instant 8.13; it serves no LLDP-MIB) behind a
// RouterOS router. The conductor's eth0 shares its MAC with its bridge and with
// eth99, a port that is never up: a port ID that is only that MAC means eth0.
func TestArubaUplinksRecorded(t *testing.T) {
	r := run(t, recordedSNMP(t, "iap", "aruba-instant-8.13"), routerOS(t, map[string]string{"ip/neighbor.json": `[
		{"interface":"ether2,bridge","mac-address":"02:00:00:00:00:07","interface-name":"02:00:00:00:00:07","discovered-by":"lldp"},
		{"interface":"ether4,bridge","mac-address":"02:00:00:00:00:0B","interface-name":"02:00:00:00:00:0B","discovered-by":"lldp"},
		{"interface":"ether7,bridge","mac-address":"02:00:00:00:00:0C","interface-name":"02:00:00:00:00:0C","discovered-by":"lldp"}]`}))
	wantLinks(t, r,
		"router-1:ether2-dev-01:eth0 lldp 80",
		"router-1:ether4-dev-02:? lldp 80",
		"router-1:ether7-dev-03:? lldp 80")
	noSuggestions(t, r)
}

// With SNMP off on the access points nothing reports them as devices. The
// router's ARP table lists them as clients, and its LLDP still places those.
func TestArubaUplinksWithoutSNMP(t *testing.T) {
	r := run(t, routerOS(t, map[string]string{"ip/arp.json": `[
		{"address":"10.0.0.21","mac-address":"02:00:00:00:31:01","interface":"bridge","status":"reachable","dynamic":"true","complete":"true"},
		{"address":"10.0.0.22","mac-address":"02:00:00:00:31:02","interface":"bridge","status":"reachable","dynamic":"true","complete":"true"},
		{"address":"10.0.0.23","mac-address":"02:00:00:00:31:03","interface":"bridge","status":"reachable","dynamic":"true","complete":"true"}]`}))
	for _, port := range []string{"ether2", "ether4", "ether7"} {
		n := 0
		for _, l := range r.Links {
			if l.A.Interface == port || l.B.Interface == port {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%s: %d cables, want 1", port, n)
		}
	}
}

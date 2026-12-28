package snmp

import (
	"slices"
	"strings"
	"testing"

	"github.com/Bestbow35/rackward/internal/collector"
	"github.com/Bestbow35/rackward/internal/correlate"
	"github.com/Bestbow35/rackward/internal/model"
)

const instantFixture = "synthetic-aruba-instant"

// instantWalk parses the fixture after change edited its walk and target.
func instantWalk(t *testing.T, change func(w Walk, raw collector.Raw)) *collector.Snapshot {
	t.Helper()
	raw, err := collector.ReadRaw("../../../testdata/snmp/" + instantFixture)
	if err != nil {
		t.Fatal(err)
	}
	w, err := ParseWalk(raw[WalkFile])
	if err != nil {
		t.Fatal(err)
	}
	change(w, raw)
	raw[WalkFile] = w.Encode()
	s, err := Parse("t", raw)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func deviceNamed(t *testing.T, s *collector.Snapshot, name string) model.Device {
	t.Helper()
	for _, d := range s.Devices {
		if d.Name == name {
			return d
		}
	}
	t.Fatalf("no device %q in %+v", name, s.Devices)
	return model.Device{}
}

// A cluster read at its conductor: three access points, each with
// its own identity and use (SYNTHETIC fixture).
func TestParseArubaInstant(t *testing.T) {
	s := load(t, instantFixture)
	if len(s.Devices) != 3 || len(s.Usage) != 3 || len(s.Warnings) != 0 {
		t.Fatalf("devices %d, usage %d, warnings %v", len(s.Devices), len(s.Usage), s.Warnings)
	}
	for _, want := range []struct {
		name, mac, ip, serial string
		cpu                   float64
		used                  int64
		uptime                float64
	}{
		{"ap-01", "02:00:00:00:31:01", "10.0.0.21", "SN-SYN-5151", 9, 300000000, 865175},
		{"ap-02", "02:00:00:00:31:02", "10.0.0.22", "SN-SYN-5152", 5, 260000000, 1220178},
		{"ap-03", "02:00:00:00:31:03", "10.0.0.23", "SN-SYN-5153", 6, 280000000, 1646526},
	} {
		d := deviceNamed(t, s, want.name)
		if d.Key != "ap:"+want.mac || d.Kind != model.KindAP || d.Vendor != "Aruba" || d.Model != "515" || d.Serial != want.serial ||
			d.OS != "Aruba Instant" || d.OSVersion != "8.13.0.0_93127" || d.MgmtIP != want.ip || d.Status != model.StatusUp ||
			!slices.Equal(d.MACs, []string{want.mac}) || d.Source != Kind {
			t.Errorf("%s: %+v", want.name, d)
		}
		n := 0
		for _, u := range s.Usage {
			if u.DeviceKey != d.Key {
				continue
			}
			n++
			if u.CPUPct == nil || *u.CPUPct != want.cpu || u.MemTotal != 500000000 || u.MemUsed == nil || *u.MemUsed != want.used ||
				u.UptimeS != want.uptime {
				t.Errorf("%s usage: %+v", want.name, u)
			}
		}
		if n != 1 {
			t.Errorf("%s: %d usage records", want.name, n)
		}
		n = 0
		for _, a := range s.Addresses {
			if a.DeviceKey == d.Key && a.IP == want.ip {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%s: address %s listed %d times", want.name, want.ip, n)
		}
	}
	// The ports read are the conductor's.
	if e := iface(t, s, "eth0"); e.DeviceKey != "ap:02:00:00:00:31:01" || e.Kind != model.IfEthernet || !e.OperUp || e.SpeedMbps != 1000 {
		t.Errorf("eth0: %+v", e)
	}
	if res := correlate.Correlate([]*collector.Snapshot{s}); len(res.Devices) != 3 || len(res.Usage) != 3 {
		t.Errorf("correlated: %d devices, %d usage", len(res.Devices), len(res.Usage))
	}
}

// A real cluster of three AP-515s (recording, see README.md). What the scrubber
// took for an address in sysDescr is the version, 8.13.0.0.
func TestParseArubaInstantRecorded(t *testing.T) {
	s := load(t, "aruba-instant-8.13")
	if len(s.Devices) != 3+26 || len(s.Usage) != 3 || len(s.Addresses) != 3+26 || len(s.Warnings) != 0 {
		t.Fatalf("devices %d, usage %d, addresses %d, warnings %v", len(s.Devices), len(s.Usage), len(s.Addresses), s.Warnings)
	}
	for _, d := range s.Devices {
		if d.Kind == model.KindClient { // TestParseArubaWiFiRecorded
			continue
		}
		if d.Kind != model.KindAP || d.Name == "" || d.Vendor != "Aruba" || d.Model != "515" || !strings.HasPrefix(d.Serial, "SN-FAKE-") ||
			d.OSVersion != "10.250.0.5" || d.MgmtIP == "" || len(d.MACs) != 1 || d.Status != model.StatusUp {
			t.Errorf("device: %+v", d)
		}
	}
	for _, u := range s.Usage {
		if u.CPUPct == nil || *u.CPUPct > 2 || u.MemTotal != 965255168 || u.MemUsed == nil || *u.MemUsed < 480e6 || *u.MemUsed > 510e6 ||
			u.UptimeS < 24*86400 || u.UptimeS > 35*86400 {
			t.Errorf("usage: %+v", u)
		}
	}
	if e := iface(t, s, "eth0"); e.DeviceKey != deviceNamed(t, s, "dev-01").Key || e.SpeedMbps != 1000 {
		t.Errorf("eth0: %+v", e)
	}
	// Its MAC table is of Wi-Fi clients, not cables.
	radios := 0
	for _, i := range s.Interfaces {
		if i.Kind == model.IfWireless && !strings.HasPrefix(i.DeviceKey, "client:") {
			radios++
		}
		if strings.HasPrefix(i.Name, "BridgePort") {
			t.Errorf("made-up port %+v", i)
		}
	}
	if radios != 4 || len(s.FDB) != 0 {
		t.Errorf("%d radio interfaces, MAC table %+v", radios, s.FDB)
	}
}

// MACs on the uplink would read as devices cabled to the access point.
func TestArubaInstantNoMACTable(t *testing.T) {
	s := instantWalk(t, func(w Walk, _ collector.Raw) {
		w[dot1qTpFdbPort+".20.2.0.0.0.32.1"] = Value{Type: 'i', Int: 1}
		w[dot1qTpFdbPort+".20.2.0.0.0.32.2"] = Value{Type: 'i', Int: 70}
	})
	if len(s.FDB) != 0 {
		t.Errorf("MAC table: %+v", s.FDB)
	}
	for _, i := range s.Interfaces {
		if strings.HasPrefix(i.Name, "BridgePort") {
			t.Errorf("made-up port %+v", i)
		}
	}
}

func TestArubaInstantDown(t *testing.T) {
	s := instantWalk(t, func(w Walk, _ collector.Raw) {
		w[aiAPStatus+".2.0.0.0.49.3"] = Value{Type: 'i', Int: 2}
		delete(w, aiAPStatus+".2.0.0.0.49.2")
	})
	if d := deviceNamed(t, s, "ap-03"); d.Status != model.StatusDown {
		t.Errorf("ap-03: %+v", d)
	}
	if d := deviceNamed(t, s, "ap-02"); d.Status != model.StatusUnknown {
		t.Errorf("ap-02 without a status: %+v", d)
	}
	if len(s.Usage) != 2 {
		t.Errorf("an access point that is down uses nothing: %+v", s.Usage)
	}
}

// Which access point answered: by its own MAC, else by what the virtual
// controller says, else by the address read. Never by guessing.
func TestArubaInstantConductor(t *testing.T) {
	noMACs := func(w Walk) {
		for k := range w.Column(ifPhysAddress) {
			delete(w, ifPhysAddress+"."+k)
		}
	}
	byIP := func(oid string) func(Walk, collector.Raw) {
		return func(w Walk, _ collector.Raw) {
			noMACs(w)
			delete(w, aiMasterIPAddress)
			w[oid] = Value{Type: 'a', Str: "10.0.0.22"}
		}
	}
	for name, c := range map[string]struct {
		change func(Walk, collector.Raw)
		want   string
	}{
		"own MAC beats a stale address": {func(w Walk, _ collector.Raw) { w[aiMasterIPAddress] = Value{Type: 'a', Str: "10.0.0.22"} }, "ap:02:00:00:00:31:01"},
		"master address":                {byIP(aiMasterIPAddress), "ap:02:00:00:00:31:02"},
		"conductor address":             {byIP(aiConductorIPAddress), "ap:02:00:00:00:31:02"},
		"address read": {func(w Walk, raw collector.Raw) {
			noMACs(w)
			w[aiMasterIPAddress] = Value{Type: 'a', Str: "0.0.0.0"}
			raw[TargetFile] = []byte("10.0.0.23\n")
		}, "ap:02:00:00:00:31:03"},
	} {
		s := instantWalk(t, c.change)
		if e := iface(t, s, "eth0"); len(s.Devices) != 3 || e.DeviceKey != c.want {
			t.Errorf("%s: %d devices, ports on %s, want %s", name, len(s.Devices), e.DeviceKey, c.want)
		}
	}
	s := instantWalk(t, func(w Walk, raw collector.Raw) {
		noMACs(w)
		delete(w, aiMasterIPAddress)
		raw[TargetFile] = []byte("ap.example\n")
	})
	if len(s.Devices) != 4 || len(s.Warnings) != 1 || !strings.Contains(s.Warnings[0], "Aruba Instant") {
		t.Errorf("nothing says which one answered: %d devices, warnings %v", len(s.Devices), s.Warnings)
	}
}

// An access point that isn't the conductor has an empty table: it is itself.
func TestArubaInstantMember(t *testing.T) {
	s := instantWalk(t, func(w Walk, _ collector.Raw) {
		for k := range w {
			if strings.HasPrefix(k, ".1.3.6.1.4.1.14823.") {
				delete(w, k)
			}
		}
	})
	if len(s.Devices) != 1 || len(s.Usage) != 0 || len(s.Warnings) != 0 {
		t.Fatalf("devices %+v usage %v warnings %v", s.Devices, s.Usage, s.Warnings)
	}
	if d := s.Devices[0]; d.Kind != model.KindAP || d.Vendor != "Aruba" || d.Model != "515" || d.OS != "Aruba Instant" ||
		d.OSVersion != "8.13.0.0" || d.MgmtIP != "10.0.0.21" {
		t.Errorf("member: %+v", d)
	}
}

// A member read on its own besides the cluster is still one device, by its MAC.
func TestArubaInstantClusterAndMember(t *testing.T) {
	cluster := load(t, instantFixture)
	member := instantWalk(t, func(w Walk, raw collector.Raw) {
		for k := range w {
			if strings.HasPrefix(k, ".1.3.6.1.4.1.14823.") || strings.HasPrefix(k, ipAdEntIfIndex) || strings.HasPrefix(k, ipAdEntNetMask) {
				delete(w, k)
			}
		}
		for k, v := range w.Column(ifPhysAddress) {
			b := slices.Clone(v.Bytes)
			if b[0] != 0 {
				b[5]++ // ap-02's ports
			}
			w[ifPhysAddress+"."+k] = Value{Type: 'x', Bytes: b}
		}
		raw[TargetFile] = []byte("10.0.0.22\n")
	})
	member.Collector = "member"
	res := correlate.Correlate([]*collector.Snapshot{cluster, member})
	if len(res.Devices) != 3 {
		t.Fatalf("devices: %+v", res.Devices)
	}
	for _, d := range res.Devices {
		if want := d.Serial == "SN-SYN-5152"; slices.Contains(d.Sources, "member") != want {
			t.Errorf("%s: sources %v", d.Name, d.Sources)
		}
	}
}

func TestArubaVersion(t *testing.T) {
	for in, want := range map[string]string{
		"8.6.0.4-8.6.0.4_74969":   "8.6.0.4_74969",
		"8.6.0.4-8.6.0.4":         "8.6.0.4",
		"6.4.4.8-4.2.4.16_67507":  "6.4.4.8-4.2.4.16_67507", // two different numbers: keep both
		"8.6.0.4-8.6.0.40_123456": "8.6.0.4-8.6.0.40_123456",
		"8.13.0.0-8.13.0.0 LSR":   "8.13.0.0",
	} {
		w := Walk{aiVirtualControllerVersion: {Type: 's', Bytes: []byte(in)}}
		if got := arubaVersion(w, ""); got != want {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
}

// Names, serials, addresses and MACs (also in the table index) are replaced,
// and the virtual controller's key never gets through.
func TestScrubArubaInstant(t *testing.T) {
	raw, err := collector.ReadRaw("../../../testdata/snmp/" + instantFixture)
	if err != nil {
		t.Fatal(err)
	}
	w, err := ParseWalk(raw[WalkFile])
	if err != nil {
		t.Fatal(err)
	}
	w[".1.3.6.1.4.1.14823.2.3.3.1.1.1.0"] = Value{Type: 's', Bytes: []byte("the-cluster-key")}
	out := string(Scrub(w, fakeMapper{}).Encode())
	for _, real := range []string{"the-cluster-key", "ap-01", "SN-SYN-5151", "10.0.0.22", ".2.0.0.0.49.2 "} {
		if strings.Contains(out, real) {
			t.Errorf("%q survived the scrub", real)
		}
	}
}

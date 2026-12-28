package snmp

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Bestbow35/rackward/internal/collector"
	"github.com/Bestbow35/rackward/internal/model"
)

// wifiOf runs arubaWiFi on two access points (…:11 at 10.0.0.11, …:12 at 10.0.0.12) and the rows.
func wifiOf(t *testing.T, rows string) *collector.Snapshot {
	t.Helper()
	w, err := ParseWalk([]byte(rows))
	if err != nil {
		t.Fatal(err)
	}
	snap := collector.NewSnapshot("iap", Kind)
	snap.Devices = []model.Device{
		{Key: "ap1", Kind: model.KindAP, MACs: []string{"02:00:00:00:00:11"}, MgmtIP: "10.0.0.11"},
		{Key: "ap2", Kind: model.KindAP, MACs: []string{"02:00:00:00:00:12"}, MgmtIP: "10.0.0.12"},
	}
	arubaWiFi(snap, w)
	return snap
}

func clientsOn(snap *collector.Snapshot, key string) []model.WiFiClient {
	for _, a := range snap.WiFi {
		if a.DeviceKey == key {
			return a.Clients
		}
	}
	return nil
}

const radio5 = `
.1.3.6.1.4.1.14823.2.3.3.1.2.2.1.3.2.0.0.0.0.17.0 x 020000001100
.1.3.6.1.4.1.14823.2.3.3.1.2.2.1.4.2.0.0.0.0.17.0 s "36E"
.1.3.6.1.4.1.14823.2.3.3.1.2.2.1.6.2.0.0.0.0.17.0 i -92
`

// The BSSID decides, also against an address read a moment earlier; the address is the fallback, and a client
// on neither is a device but on no access point.
func TestArubaClientPlacement(t *testing.T) {
	snap := wifiOf(t, radio5+`
.1.3.6.1.4.1.14823.2.3.3.1.2.3.1.4.2.0.0.0.0.18.0 x 020000001200
.1.3.6.1.4.1.14823.2.3.3.1.2.4.1.2.2.0.0.0.3.1 x 020000001200
.1.3.6.1.4.1.14823.2.3.3.1.2.4.1.4.2.0.0.0.3.1 a 10.0.0.11
.1.3.6.1.4.1.14823.2.3.3.1.2.4.1.2.2.0.0.0.3.2 x 020000001101
.1.3.6.1.4.1.14823.2.3.3.1.2.4.1.4.2.0.0.0.3.2 a 10.0.0.11
.1.3.6.1.4.1.14823.2.3.3.1.2.4.1.2.2.0.0.0.3.3 x 020000009900
.1.3.6.1.4.1.14823.2.3.3.1.2.4.1.4.2.0.0.0.3.3 a 10.0.0.99
`)
	if c := clientsOn(snap, "ap2"); len(c) != 1 || c[0].MAC != "02:00:00:00:03:01" {
		t.Errorf("ap2 = %+v", c)
	}
	if c := clientsOn(snap, "ap1"); len(c) != 1 || c[0].MAC != "02:00:00:00:03:02" || c[0].Channel != 36 {
		t.Errorf("ap1 = %+v", c)
	}
	if len(snap.Devices) != 5 || len(snap.Warnings) != 1 {
		t.Errorf("devices = %d, warnings = %q", len(snap.Devices), snap.Warnings)
	}
}

// Without a signal-to-noise ratio, or without the radio's noise floor, there is no signal to report.
func TestArubaSignal(t *testing.T) {
	const client = `
.1.3.6.1.4.1.14823.2.3.3.1.2.4.1.2.2.0.0.0.3.1 x 020000001101
.1.3.6.1.4.1.14823.2.3.3.1.2.4.1.4.2.0.0.0.3.1 a 10.0.0.11
`
	const snr = ".1.3.6.1.4.1.14823.2.3.3.1.2.4.1.7.2.0.0.0.3.1 i 40\n"
	noise := ".1.3.6.1.4.1.14823.2.3.3.1.2.2.1.6.2.0.0.0.0.17.0 i "
	for name, c := range map[string]struct {
		rows   string
		signal int
	}{
		"noise -92": {radio5 + client + snr, -52},
		"noise 92":  {radio5 + noise + "92\n" + client + snr, -52},
		"noise 0":   {radio5 + noise + "0\n" + client + snr, 0},
		"no SNR":    {radio5 + client, 0},
		"no radio":  {client + snr, 0},
	} {
		got := clientsOn(wifiOf(t, c.rows), "ap1")
		if len(got) != 1 || got[0].SignalDBm != c.signal {
			t.Errorf("%s: %+v, want signal %d", name, got, c.signal)
		}
	}
}

// A radio that is down, and a third one (its band can't be told), are left out.
func TestArubaRadiosLeftOut(t *testing.T) {
	snap := wifiOf(t, radio5+`
.1.3.6.1.4.1.14823.2.3.3.1.2.2.1.4.2.0.0.0.0.17.1 s "6"
.1.3.6.1.4.1.14823.2.3.3.1.2.2.1.20.2.0.0.0.0.17.1 i 2
.1.3.6.1.4.1.14823.2.3.3.1.2.2.1.4.2.0.0.0.0.17.2 s "37E"
`)
	if len(snap.WiFi) != 1 || len(snap.WiFi[0].Radios) != 1 || snap.WiFi[0].Radios[0].Name != "radio0" {
		t.Errorf("wifi = %+v", snap.WiFi)
	}
	if s := wifiOf(t, ""); len(s.WiFi) != 0 { // not the virtual controller: its tables are empty
		t.Errorf("empty tables: %+v", s.WiFi)
	}
}

// An access point on another one's Wi-Fi is that access point, not a new client.
func TestArubaMeshPoint(t *testing.T) {
	snap := wifiOf(t, `
.1.3.6.1.4.1.14823.2.3.3.1.2.4.1.2.2.0.0.0.0.18 x 020000001100
.1.3.6.1.4.1.14823.2.3.3.1.2.4.1.4.2.0.0.0.0.18 a 10.0.0.11
`)
	if c := clientsOn(snap, "ap1"); len(c) != 1 || c[0].DeviceKey != "ap2" || len(snap.Devices) != 2 {
		t.Errorf("wifi = %+v, %d devices", snap.WiFi, len(snap.Devices))
	}
}

func TestArubaChannel(t *testing.T) {
	str := func(s string) Value { return Value{Type: 's', Bytes: []byte(s)} }
	for _, c := range []struct {
		v         Value
		ch, width int
	}{
		{str("6"), 6, 20}, {str("36+"), 36, 40}, {str("44-"), 44, 40}, {str("100E"), 100, 80}, {str("36S"), 36, 160},
		{str(""), 0, 0}, {str("N/A"), 0, 0}, {str("E"), 0, 0},
		{Value{Type: 'i', Int: 11}, 11, 0}, {Value{Type: 'i', Int: 1<<8 | 36}, 36, 0},
	} {
		if ch, w := arubaChannel(c.v); ch != c.ch || w != c.width {
			t.Errorf("%+v = %d, %d MHz, want %d, %d", c.v, ch, w, c.ch, c.width)
		}
	}
}

// The whole read (SYNTHETIC fixture): every access point has its two radios, and every client is on the right one.
func TestParseArubaWiFi(t *testing.T) {
	s := load(t, "synthetic-aruba-instant-wifi")
	if len(s.Devices) != 7 || len(s.WiFi) != 3 || len(s.Warnings) != 0 {
		t.Fatalf("devices = %d, wifi = %d, warnings = %q", len(s.Devices), len(s.WiFi), s.Warnings)
	}
	type client struct {
		mac, band                   string
		channel, signal, noise      int
		toClientMbps, fromClientMbs float64
	}
	for ap, want := range map[string]struct {
		ch5, ch24 int
		clients   []client
	}{
		"ap:02:00:00:00:31:01": {100, 11, []client{
			{"02:00:00:00:03:01", model.Band5, 100, -53, -95, 866, 6},
			{"02:00:00:00:03:02", model.Band24, 11, -67, -97, 72, 58}}},
		"ap:02:00:00:00:31:02": {116, 1, []client{{"02:00:00:00:03:03", model.Band5, 116, -59, -94, 433, 400}}},
		"ap:02:00:00:00:31:03": {100, 11, []client{{"02:00:00:00:03:04", model.Band24, 11, -78, -98, 24, 6}}},
	} {
		var got *model.WiFiAP
		for i := range s.WiFi {
			if s.WiFi[i].DeviceKey == ap {
				got = &s.WiFi[i]
			}
		}
		if got == nil || len(got.Radios) != 2 || len(got.Clients) != len(want.clients) || got.Source != s.Collector {
			t.Errorf("%s: %+v", ap, got)
			continue
		}
		a, b := got.Radios[0], got.Radios[1]
		if a.Band != model.Band5 || a.Channel != want.ch5 || a.WidthMHz != 80 || a.TxPowerDBm == nil || a.UtilPct == nil ||
			b.Band != model.Band24 || b.Channel != want.ch24 || b.WidthMHz != 20 || a.Clients+b.Clients != len(want.clients) {
			t.Errorf("%s radios: %+v", ap, got.Radios)
		}
		for i, w := range want.clients {
			c := got.Clients[i]
			if c.MAC != w.mac || c.DeviceKey != "client:"+w.mac || c.Band != w.band || c.Channel != w.channel || c.SignalDBm != w.signal ||
				c.NoiseDBm == nil || *c.NoiseDBm != w.noise || c.TxMbps != w.toClientMbps || c.RxMbps != w.fromClientMbs {
				t.Errorf("%s client: %+v, want %+v", ap, c, w)
			}
		}
	}
	if d := deviceNamed(t, s, "phone-01"); d.Kind != model.KindClient || !d.Observed || d.MgmtIP != "10.0.0.31" {
		t.Errorf("phone-01: %+v", d)
	}
}

// The real cluster (recording, see README.md): all 26 clients are on the access point their row names, and on a radio, as
// many as that radio says it has.
func TestParseArubaWiFiRecorded(t *testing.T) {
	const fixture = "aruba-instant-8.13"
	s := load(t, fixture)
	raw, err := collector.ReadRaw("../../../testdata/snmp/" + fixture)
	if err != nil {
		t.Fatal(err)
	}
	w, err := ParseWalk(raw[WalkFile])
	if err != nil {
		t.Fatal(err)
	}
	ip := map[string]string{}
	for _, d := range s.Devices {
		ip[d.Key] = d.MgmtIP
	}
	if len(s.WiFi) != 3 {
		t.Fatalf("access points = %d", len(s.WiFi))
	}
	total := 0
	for _, ap := range s.WiFi {
		if len(ap.Radios) != 2 {
			t.Fatalf("%s radios: %+v", ap.DeviceKey, ap.Radios)
		}
		on := map[string]int{}
		for _, c := range ap.Clients {
			total++
			on[c.Band]++
			if row := w[aiClientAPIP+"."+macArcs(c.MAC)].Str; row == "" || row != ip[ap.DeviceKey] {
				t.Errorf("client %s is on %s, its row says %q", c.MAC, ip[ap.DeviceKey], row)
			}
			if c.SignalDBm > -30 || c.SignalDBm < -90 || c.NoiseDBm == nil || c.TxMbps == 0 || c.RxMbps == 0 {
				t.Errorf("client %+v", c)
			}
		}
		for i, want := range []struct {
			band         string
			width        int
			power, limit float64
		}{{model.Band5, 80, 18, 10}, {model.Band24, 20, 9, 30}} {
			r := ap.Radios[i]
			if r.Band != want.band || r.WidthMHz != want.width || r.TxPowerDBm == nil || *r.TxPowerDBm != want.power ||
				r.UtilPct == nil || *r.UtilPct > want.limit || r.Clients != on[r.Band] {
				t.Errorf("%s radio: %+v, clients found %v", ap.DeviceKey, r, on)
			}
		}
	}
	if total != 26 {
		t.Errorf("clients = %d, want 26", total)
	}
}

// countingMapper counts MACs up like the scrubber's own map does.
type countingMapper struct {
	fakeMapper
	macs map[string]string
}

func (c countingMapper) MAC(real string) string {
	if c.macs[real] == "" {
		c.macs[real] = fmt.Sprintf("02:00:00:00:00:%02x", len(c.macs)+1)
	}
	return c.macs[real]
}

// Client names, MACs and BSSIDs are replaced in values and indices, and every client is still on its access point and
// radio after it, also on a second SSID.
func TestScrubArubaWiFi(t *testing.T) {
	raw, err := collector.ReadRaw("../../../testdata/snmp/synthetic-aruba-instant-wifi")
	if err != nil {
		t.Fatal(err)
	}
	w, err := ParseWalk(raw[WalkFile])
	if err != nil {
		t.Fatal(err)
	}
	second := Value{Type: 'x', Bytes: []byte{2, 0, 0, 0, 0x31, 0x32}} // ap-01, radio 1
	w[aiWlanBSSID+".2.0.0.0.49.1.2"] = second
	w[aiClientBSSID+".2.0.0.0.3.2"] = second
	places := func(walk []byte) []string {
		s, err := Parse("t", collector.Raw{WalkFile: walk})
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, a := range s.WiFi {
			for _, c := range a.Clients {
				out = append(out, fmt.Sprintf("channel %d of %v, %d dBm", c.Channel, []int{a.Radios[0].Channel, a.Radios[1].Channel}, c.SignalDBm))
			}
		}
		slices.Sort(out)
		return out
	}
	scrubbed := Scrub(w, countingMapper{macs: map[string]string{}}).Encode()
	if a, b := places(w.Encode()), places(scrubbed); len(a) != 4 || !slices.Equal(a, b) {
		t.Errorf("clients before: %q\nafter: %q", a, b)
	}
	for _, real := range []string{"phone-01", "10.0.0.31", "020000003121", "020000003132", ".2.0.0.0.3.1 ", ".2.0.0.0.49.1.0 "} {
		if strings.Contains(string(scrubbed), real) {
			t.Errorf("%q survived the scrub", real)
		}
	}
}

package snmp

import (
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

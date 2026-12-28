package diff

import (
	"bytes"
	"testing"

	"github.com/Bestbow35/rackward/internal/collector"
	"github.com/Bestbow35/rackward/internal/model"
)

// A client that turns up on another access point of an Aruba Instant cluster is one wifi_roamed, read over SNMP to
// the event (SYNTHETIC fixture).
func TestArubaInstantRoamed(t *testing.T) {
	raw, err := collector.ReadRaw("../../testdata/snmp/synthetic-aruba-instant-wifi")
	if err != nil {
		t.Fatal(err)
	}
	read := func(walk []byte) map[string]*collector.Snapshot {
		p, _ := collector.ParserFor("snmp")
		s, err := p("iap", collector.Raw{"walk.txt": walk, "target.txt": raw["target.txt"]})
		if err != nil {
			t.Fatal(err)
		}
		return map[string]*collector.Snapshot{"iap": s}
	}
	// phone-01's row, on ap-01 and then on ap-03: the BSSID and the access point's address both change.
	const row = ".1.3.6.1.4.1.14823.2.3.3.1.2.4.1."
	moved := raw["walk.txt"]
	for from, to := range map[string]string{
		row + "2.2.0.0.0.3.1 x 020000003121": row + "2.2.0.0.0.3.1 x 020000003321",
		row + "4.2.0.0.0.3.1 a 10.0.0.21":    row + "4.2.0.0.0.3.1 a 10.0.0.23",
	} {
		if !bytes.Contains(moved, []byte(from)) {
			t.Fatalf("the fixture has no %q", from)
		}
		moved = bytes.Replace(moved, []byte(from), []byte(to), 1)
	}

	w := newWorld(t)
	want(t, w.cycle(read(raw["walk.txt"])), model.EventBaseline)
	want(t, w.cycle(read(raw["walk.txt"])))
	evs := w.cycle(read(moved))
	want(t, evs, model.EventWiFiRoamed)
	if evs[0].Summary != "phone-01 moved from ap-01 to ap-03" {
		t.Errorf("summary = %q", evs[0].Summary)
	}
	want(t, w.cycle(read(moved)))        // it stays
	want(t, w.cycle(read(moved), "iap")) // a failed read says nothing
}

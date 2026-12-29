package home

import (
	"testing"

	"github.com/Bestbow35/rackward/internal/diff"
	"github.com/Bestbow35/rackward/internal/model"
	"github.com/Bestbow35/rackward/internal/store"
)

func arubaLab() *diff.State {
	st := &diff.State{}
	add := func(id string, s model.Status, os string, sources ...string) {
		st.Devices = append(st.Devices, diff.Device{Device: model.Device{ID: id, Name: id, Kind: model.KindAP, OS: os, OSVersion: "8.13.0.0",
			Status: s, Sources: sources}, Present: true})
	}
	add("ap1", model.StatusUp, arubaOS, "iap", "iap-ssh", "member")
	add("ap2", model.StatusUp, arubaOS, "iap", "iap-ssh")
	add("ap3", model.StatusDown, arubaOS, "iap")
	add("sw", model.StatusUp, "", "sw")
	mem := func(n int64) *int64 { return &n }
	st.Usage = []diff.UsageState{
		{Usage: model.Usage{DeviceID: "ap1", Source: "iap", CPUPct: pct(4), MemUsed: mem(60), MemTotal: 100, UptimeS: 9000}},
		{Usage: model.Usage{DeviceID: "ap2", Source: "iap", CPUPct: pct(12), MemUsed: mem(40), MemTotal: 100, UptimeS: 500}},
		{Usage: model.Usage{DeviceID: "ap3", Source: "iap", CPUPct: pct(99), UptimeS: 1}}, // from before it went down
	}
	return st
}

func TestWebSources(t *testing.T) {
	got := WebSources([]SourceRef{{Name: "pve", Kind: "proxmox", URL: "https://10.0.0.10:8006"}, {Name: "sw", Kind: "snmp", URL: "10.0.0.2"},
		{Name: "member", Kind: "snmp", URL: "10.0.0.31"}, {Name: "iap", Kind: "snmp", URL: "10.0.0.30"}}, arubaLab())
	if len(got) != 2 || got[0].Name != "pve" || got[1].Name != "iap" || got[1].URL != "https://10.0.0.30:4343/" {
		t.Errorf("%+v", got)
	}
	for in, want := range map[string]string{"iap.lan:161": "https://iap.lan:4343/", "[fd00::1]:161": "https://[fd00::1]:4343/",
		"fd00::1": "https://[fd00::1]:4343/", "": ""} {
		if u := arubaURL(in); u != want {
			t.Errorf("%q: %q, want %q", in, u, want)
		}
	}
}

// TestArubaCard: the worst access point speaks for the cluster, one that is
// down counts only as down, and an alert about any of them is on the card.
func TestArubaCard(t *testing.T) {
	st := arubaLab()
	tiles := Build(Input{Sources: []Source{{Name: "iap", Kind: arubaKind, URL: "https://10.0.0.30:4343/", Status: "up"}}})
	if len(tiles) != 1 || tiles[0].App != arubaApp {
		t.Fatalf("%+v", tiles)
	}
	l := NewLive(tiles, LiveInput{State: st, Incidents: []store.Incident{{ID: 1, Key: "device:ap3", Title: "ap3 is down", DeviceID: "ap3", State: store.IncidentOpen}}})
	f := map[string]Fact{}
	for _, x := range l.Facts("source:iap", false) {
		f[x.Key] = x
	}
	if f["uptime"].Value != 500.0 || f["cpu"].Value != 12.0 || f["memory"].Value != 60.0 || f["aps"].Value != "2 / 3" || f["aps"].Level != LevelDanger ||
		f["version"].Value != "8.13.0.0" {
		t.Errorf("%+v", f)
	}
	if _, cards := l.Problems(); len(cards["source:iap"]) != 1 {
		t.Errorf("problems: %+v", cards)
	}
}

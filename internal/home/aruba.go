package home

import (
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"

	"github.com/Bestbow35/rackward/internal/diff"
	"github.com/Bestbow35/rackward/internal/model"
)

// An Aruba Instant cluster's card (decision 0176): one for all its access
// points. Its source is a plain SNMP one, so what was read says what it is.

const (
	arubaApp = "aruba-instant"
	// arubaKind is the preset such a source is made with (internal/sources); stored, it is "snmp".
	arubaKind = "aruba_iap"
	arubaOS   = "Aruba Instant" // Device.OS as the snmp collector writes it
	arubaPort = "4343"          // the virtual controller's web page
)

// WebSources are the sources that have a card on Home. An SNMP source has one
// only when it reads an Aruba Instant cluster, by its web page's address; any
// other is left out.
func WebSources(refs []SourceRef, st *diff.State) []SourceRef {
	clusters := map[string][]string{}
	for _, r := range refs {
		if r.Kind == "snmp" {
			if aps := arubaCluster(st, r.Name); len(aps) > 0 {
				var ids []string
				for _, d := range aps {
					ids = append(ids, d.ID)
				}
				clusters[r.Name] = ids
			}
		}
	}
	var out []SourceRef
	for _, r := range refs {
		if r.Kind == "snmp" {
			if clusters[r.Name] == nil || partOfAnother(r.Name, clusters) {
				continue
			}
			r.Kind, r.URL = arubaKind, arubaURL(r.URL)
		}
		out = append(out, r)
	}
	return out
}

// partOfAnother: another source has all of this one's access points (a member
// that is a source of its own next to its cluster).
func partOfAnother(name string, clusters map[string][]string) bool {
	own := clusters[name]
	for other, ids := range clusters {
		if other == name || len(ids) < len(own) || (len(ids) == len(own) && other > name) {
			continue
		}
		if !slices.ContainsFunc(own, func(id string) bool { return !slices.Contains(ids, id) }) {
			return true
		}
	}
	return false
}

// arubaURL is the web page of the cluster an SNMP source reads at target ("host" or "host:port").
func arubaURL(target string) string {
	host := strings.TrimSpace(target)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		return ""
	}
	return (&url.URL{Scheme: "https", Host: net.JoinHostPort(host, arubaPort), Path: "/"}).String()
}

// arubaCluster are the access points a source lists.
func arubaCluster(st *diff.State, source string) []*diff.Device {
	var out []*diff.Device
	for i := range st.Devices {
		if d := &st.Devices[i]; d.Present && d.OS == arubaOS && slices.Contains(d.Sources, source) {
			out = append(out, d)
		}
	}
	return out
}

// tileCluster are the access points tile t speaks for, nil for any other card.
// dev is the device behind it.
func tileCluster(st *diff.State, t *Tile, dev string) []*diff.Device {
	if t.App != arubaApp {
		return nil
	}
	for _, k := range append([]string{t.Key}, t.Members...) {
		if name, ok := strings.CutPrefix(k, "source:"); ok {
			return arubaCluster(st, name)
		}
	}
	// A checked service at that address: the source that lists its access point.
	for i := range st.WiFi {
		if w := &st.WiFi[i]; dev != "" && w.DeviceID == dev {
			if aps := arubaCluster(st, w.Source); len(aps) > 0 {
				return aps
			}
		}
	}
	return nil
}

// clusterFacts: a cluster has no processor or memory of its own, so the access
// point worst off speaks for all: an average would hide it.
func (l *Live) clusterFacts(aps []*diff.Device, hasWidget bool) []Fact {
	st := l.in.State
	ids := map[string]bool{}
	up := 0
	var uptime, cpu, mem *float64
	usage := st.UsageByDevice()
	worst := func(cur, v *float64) *float64 {
		if v == nil || (cur != nil && *cur >= *v) {
			return cur
		}
		return v
	}
	for _, d := range aps {
		ids[d.ID] = true
		if d.Status == model.StatusDown {
			continue
		}
		if d.Status == model.StatusUp {
			up++
		}
		u, ok := usage[d.ID]
		if !ok {
			continue
		}
		cpu, mem = worst(cpu, u.CPUPct), worst(mem, u.MemUsedPct())
		if s := u.UptimeS; s > 0 && (uptime == nil || s < *uptime) {
			uptime = &s
		}
	}
	var out []Fact
	add := func(key, label, hint string, v *float64, format string) {
		if v == nil {
			return
		}
		f := Fact{Key: key, Label: label, Value: *v, Format: format, Main: !hasWidget}
		if len(aps) > 1 && hint != "" { // with one access point there is nothing to compare
			f.Label, f.Hint = hint+" "+label, map[string]string{
				"min": "The access point that started last", "max": "The access point that uses most"}[hint]
		}
		out = append(out, f)
	}
	add("uptime", "uptime", "min", uptime, "duration")
	add("cpu", "CPU", "max", cpu, "percent")
	add("memory", "RAM", "max", mem, "percent")
	if clients, n := st.CountWiFi(func(w *diff.WiFiState) bool { return ids[w.DeviceID] }); n > 0 {
		c := float64(clients)
		add("wifi", "clients", "", &c, "number")
		out[len(out)-1].Hint = "Devices on the cluster's Wi-Fi"
	}
	f := Fact{Key: "aps", Label: "access points up", Value: fmt.Sprintf("%d / %d", up, len(aps)), Format: "text"}
	if slices.ContainsFunc(aps, func(d *diff.Device) bool { return d.Status == model.StatusDown }) {
		f.Level = LevelDanger
	}
	out = append(out, f)
	if i := slices.IndexFunc(aps, func(d *diff.Device) bool { return d.OSVersion != "" }); i >= 0 {
		out = append(out, Fact{Key: "version", Label: "version", Value: shortVersion(aps[i].OSVersion), Format: "text"})
	}
	return out
}

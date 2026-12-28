package snmp

import (
	"fmt"
	"slices"
	"strings"

	"github.com/Bestbow35/rackward/internal/collector"
	"github.com/Bestbow35/rackward/internal/model"
)

// Aruba Instant (decision 0169). The access points of a cluster elect one of
// them (the conductor) to run the virtual controller. Its agent lists every
// access point in AI-AP-MIB aiAccessPointTable, so one source gives the whole
// cluster. On the other access points that table is empty: read directly, such
// an agent is only itself.

// instantAP is one aiAccessPointTable row.
type instantAP struct {
	mac, name, ip, serial, model string
	status                       model.Status
	usage                        model.Usage
}

// key is the access point's snapshot key. It is its MAC and not "self" for the
// one that answers: the conductor role moves between access points.
func (a *instantAP) key() string { return "ap:" + a.mac }

// arubaModel reads "515" out of "ArubaOS (MODEL: 515), Version 8.6.0.4-8.6.0.4".
func arubaModel(descr string) string {
	_, s, ok := strings.Cut(descr, "(MODEL: ")
	if !ok {
		return ""
	}
	s, _, _ = strings.Cut(s, ")")
	return strings.TrimSpace(s)
}

// arubaVersion is the firmware version: the virtual controller's, which has
// the build number, else sysDescr's. Aruba writes it as "8.6.0.4-8.6.0.4_74969";
// the first half is left out when it only repeats the second, and so is what
// follows a space (the release type, "8.13.0.0 LSR").
func arubaVersion(w Walk, descr string) string {
	v := strings.TrimSpace(w.Text(aiVirtualControllerVersion))
	if v == "" {
		_, v, _ = strings.Cut(firstLine(descr), "Version ")
	}
	v, _, _ = strings.Cut(strings.TrimSpace(v), " ")
	if a, b, ok := strings.Cut(v, "-"); ok && (b == a || strings.HasPrefix(b, a+"_")) {
		return b
	}
	return v
}

// arubaDevice fills what an Instant agent says about itself.
func arubaDevice(w Walk, d *model.Device, descr string) {
	d.OS, d.OSVersion = "Aruba Instant", arubaVersion(w, descr)
	if d.Model == "" {
		d.Model = arubaModel(descr)
	}
}

// instantAPs reads aiAccessPointTable, sorted by MAC. The MAC comes from the
// table index, so a row survives the loss of any one column.
func instantAPs(w Walk) []*instantAP {
	idx := map[string]Value{}
	for _, col := range arubaAPColumns {
		for k, v := range w.Column(col) {
			idx[k] = v
		}
	}
	var out []*instantAP
	for _, k := range sortedKeys(idx) {
		mac := macFromArcs(arcs(k))
		if !model.UsableMAC(mac) {
			continue
		}
		at := func(col string) Value { return w[col+"."+k] }
		str := func(col string) string { return strings.TrimSpace(at(col).Text()) }
		a := &instantAP{mac: mac, name: str(aiAPName), serial: str(aiAPSerialNum), model: str(aiAPModelName),
			ip: usableIP(at(aiAPIPAddress).Str), status: model.StatusUnknown}
		switch n, _ := at(aiAPStatus).Number(); n {
		case 1:
			a.status = model.StatusUp
		case 2:
			a.status = model.StatusDown
		}
		a.usage = model.Usage{DeviceKey: a.key(), Source: Kind}
		if n, ok := at(aiAPCPUUtilization).Number(); ok && n >= 0 && n <= 100 {
			a.usage.CPUPct = model.F(float64(n))
		}
		if total, ok := at(aiAPTotalMemory).Number(); ok && total > 0 {
			a.usage.MemTotal = total
			if free, ok := at(aiAPMemoryFree).Number(); ok && free >= 0 && free <= total {
				used := total - free
				a.usage.MemUsed = &used
			}
		}
		if n, ok := at(aiAPUptime).Number(); ok && n > 0 {
			a.usage.UptimeS = float64(n) / 100 // TimeTicks
		}
		out = append(out, a)
	}
	return out
}

// usableIP drops the "0.0.0.0" Instant writes for an address that isn't set.
func usableIP(s string) string {
	if s == "0.0.0.0" {
		return ""
	}
	return s
}

// answering finds the access point whose agent this is: the one with a MAC of
// the agent's own ports, else the one the virtual controller says it runs on,
// else the one at the address that was read. Nil when none of them says.
func answering(w Walk, aps []*instantAP, own []string, target string) *instantAP {
	var found *instantAP
	for _, a := range aps {
		if slices.Contains(own, a.mac) {
			if found != nil { // not evidence for one of them
				found = nil
				break
			}
			found = a
		}
	}
	if found != nil {
		return found
	}
	for _, ip := range []string{usableIP(w[aiConductorIPAddress].Str), usableIP(w[aiMasterIPAddress].Str), target} {
		for _, a := range aps {
			if ip != "" && a.ip == ip {
				return a
			}
		}
	}
	return nil
}

// instantSelf makes the agent's own record the access point it is: the target
// may be the virtual controller's address, which moves with the role, and
// sysName need not be the access point's name.
func instantSelf(d *model.Device, a *instantAP) {
	d.Key = a.key()
	d.Name = orElse(a.name, d.Name)
	d.Model = orElse(a.model, d.Model)
	d.Serial = orElse(a.serial, d.Serial)
	d.MgmtIP = orElse(a.ip, d.MgmtIP)
	if !slices.Contains(d.MACs, a.mac) {
		d.MACs = append(d.MACs, a.mac)
	}
}

func orElse(s, fallback string) string {
	if s != "" {
		return s
	}
	return fallback
}

// instantCluster adds the other access points as devices of their own, and
// every access point's address and use. self is the agent's own record. All of
// a cluster runs one firmware version, the virtual controller's.
func instantCluster(snap *collector.Snapshot, aps []*instantAP, me *instantAP, self model.Device) {
	if len(aps) > 0 && me == nil {
		snap.Warnf("Aruba Instant: none of the %d access points in the cluster's list is recognised as the one that answered; it is shown separately", len(aps))
	}
	for _, a := range aps {
		if a != me {
			snap.Devices = append(snap.Devices, model.Device{
				Key: a.key(), Kind: model.KindAP, Name: a.name, Vendor: self.Vendor, Model: a.model, Serial: a.serial,
				OS: self.OS, OSVersion: self.OSVersion, MgmtIP: a.ip, MACs: []string{a.mac}, Status: a.status, Source: Kind,
			})
		}
		known := slices.ContainsFunc(snap.Addresses, func(x model.Address) bool { return x.DeviceKey == a.key() && x.IP == a.ip })
		if a.ip != "" && !known {
			snap.Addresses = append(snap.Addresses, model.Address{DeviceKey: a.key(), IP: a.ip, Source: Kind})
		}
		// What an access point that is down used last isn't what it uses now.
		if a.status != model.StatusDown && !a.usage.Empty() {
			snap.Usage = append(snap.Usage, a.usage)
		}
	}
}

// ifTypeRadioMAC is the IANAifType of an Instant radio's interface, one per
// radio and network ("radio1_ssid_id2").
const ifTypeRadioMAC = 188

// instantRadios marks the radios' interfaces as wireless.
func instantRadios(w Walk, rows map[int]*ifRow) {
	for n, r := range rows {
		if t, _ := w[fmt.Sprintf("%s.%d", ifType, n)].Number(); t == ifTypeRadioMAC {
			r.Kind = model.IfWireless
		}
	}
}

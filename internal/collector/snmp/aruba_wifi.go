package snmp

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/Bestbow35/rackward/internal/collector"
	"github.com/Bestbow35/rackward/internal/model"
)

// AI-AP-MIB, Aruba Instant's radios, BSSIDs and Wi-Fi clients. The AP that runs the virtual controller answers for the
// whole cluster; on the others the tables are empty.
const (
	// aiRadioTable (index = the AP's MAC + radio number).
	aiRadioMAC       = ".1.3.6.1.4.1.14823.2.3.3.1.2.2.1.3"
	aiRadioChannel   = ".1.3.6.1.4.1.14823.2.3.3.1.2.2.1.4"
	aiRadioTxPower   = ".1.3.6.1.4.1.14823.2.3.3.1.2.2.1.5"
	aiRadioNoise     = ".1.3.6.1.4.1.14823.2.3.3.1.2.2.1.6"
	aiRadioUtil64    = ".1.3.6.1.4.1.14823.2.3.3.1.2.2.1.8" // average over 64 s
	aiRadioStatus    = ".1.3.6.1.4.1.14823.2.3.3.1.2.2.1.20"
	aiRadioClientNum = ".1.3.6.1.4.1.14823.2.3.3.1.2.2.1.21"
	// aiWlanTable (index = the AP's MAC + WLAN number).
	aiWlanBSSID = ".1.3.6.1.4.1.14823.2.3.3.1.2.3.1.4"
	// aiClientTable (index = the client's MAC).
	aiClientBSSID  = ".1.3.6.1.4.1.14823.2.3.3.1.2.4.1.2"
	aiClientIP     = ".1.3.6.1.4.1.14823.2.3.3.1.2.4.1.3"
	aiClientAPIP   = ".1.3.6.1.4.1.14823.2.3.3.1.2.4.1.4"
	aiClientName   = ".1.3.6.1.4.1.14823.2.3.3.1.2.4.1.5"
	aiClientSNR    = ".1.3.6.1.4.1.14823.2.3.3.1.2.4.1.7"
	aiClientTxRate = ".1.3.6.1.4.1.14823.2.3.3.1.2.4.1.11"
	aiClientRxRate = ".1.3.6.1.4.1.14823.2.3.3.1.2.4.1.15"
)

// arubaWiFiRoots are the columns arubaWiFi reads.
var arubaWiFiRoots = []string{
	aiRadioMAC, aiRadioChannel, aiRadioTxPower, aiRadioNoise, aiRadioUtil64, aiRadioStatus, aiRadioClientNum,
	aiWlanBSSID,
	aiClientBSSID, aiClientIP, aiClientAPIP, aiClientName, aiClientSNR, aiClientTxRate, aiClientRxRate,
}

// arubaRadio is a running radio, with what places a client on it.
type arubaRadio struct {
	model.WiFiRadio
	mac     uint64 // its first BSSID
	noise   int    // dBm, 0 = not reported
	counted bool   // the agent says how many clients it has
}

// arubaWiFi reports the radios of the access points in snap and the clients on them, and adds the clients as observed
// devices. The access points must be in snap.Devices, each with its MAC and its own address.
func arubaWiFi(snap *collector.Snapshot, w Walk) {
	byMAC, byIP, known := map[string]string{}, map[string]string{}, map[string]string{}
	for _, d := range snap.Devices {
		for _, m := range d.MACs {
			known[m] = d.Key
		}
		if d.Kind != model.KindAP {
			continue
		}
		for _, m := range d.MACs {
			byMAC[m] = d.Key
		}
		if d.MgmtIP != "" {
			byIP[d.MgmtIP] = d.Key
		}
	}

	radios := map[string][]*arubaRadio{} // by device key
	aps := map[string]bool{}
	for _, k := range sortedKeys(w.Column(aiRadioChannel)) {
		mac, n := apIndex(k)
		ap := byMAC[mac]
		if ap == "" {
			continue
		}
		aps[ap] = true
		if r := arubaRadioRow(w, k, n); r != nil {
			radios[ap] = append(radios[ap], r)
		}
	}
	bssids := map[string]string{} // BSSID → device key
	for k, v := range w.Column(aiWlanBSSID) {
		mac, _ := apIndex(k)
		if ap, b := byMAC[mac], macBytes(v.Bytes); ap != "" && model.UsableMAC(b) {
			bssids[b] = ap
			aps[ap] = true
		}
	}

	clients, unplaced := map[string][]model.WiFiClient{}, 0
	for _, k := range sortedKeys(w.Column(aiClientBSSID)) {
		mac := macFromArcs(arcs(k))
		if !model.UsableMAC(mac) {
			continue
		}
		key := known[mac] // an access point on another one's Wi-Fi (mesh) is already there
		if key == "" {
			key = arubaClient(snap, w, k, mac)
		}
		// The BSSID says which access point; its address is only asked when no table lists the BSSID.
		bssid := macBytes(w[aiClientBSSID+"."+k].Bytes)
		ap := bssids[bssid]
		if ap == "" {
			ap = byIP[w[aiClientAPIP+"."+k].Str]
		}
		if ap == "" || ap == key {
			unplaced++
			continue
		}
		aps[ap] = true
		c := model.WiFiClient{DeviceKey: key, MAC: mac}
		// The MIB calls these the client's, but Tx is what the access point sends: on a real cluster an idle client's
		// Rx rate is the lowest there is (1 or 6 Mbps, its power-save frames), and Android and Linux clients have far more Tx than Rx bytes.
		if n, ok := w[aiClientTxRate+"."+k].Number(); ok && n > 0 {
			c.TxMbps = float64(n)
		}
		if n, ok := w[aiClientRxRate+"."+k].Number(); ok && n > 0 {
			c.RxMbps = float64(n)
		}
		if r := radioOf(radios[ap], bssid); r != nil {
			c.Band, c.Channel = r.Band, r.Channel
			if !r.counted {
				r.Clients++
			}
			if r.noise != 0 {
				c.NoiseDBm = &r.noise
				// The agent gives the signal only as its distance to the noise.
				if snr, ok := w[aiClientSNR+"."+k].Number(); ok && snr > 0 && int(snr) < -r.noise {
					c.SignalDBm = r.noise + int(snr)
				}
			}
		}
		clients[ap] = append(clients[ap], c)
	}
	if unplaced > 0 {
		snap.Warnf("%d Wi-Fi clients are on no access point the agent lists", unplaced)
	}

	for _, d := range slices.Clone(snap.Devices) {
		if !aps[d.Key] {
			continue
		}
		delete(aps, d.Key)
		ap := model.WiFiAP{DeviceKey: d.Key, Source: snap.Collector, Radios: []model.WiFiRadio{}, Clients: clients[d.Key]}
		if ap.Clients == nil {
			ap.Clients = []model.WiFiClient{}
		}
		for _, r := range radios[d.Key] {
			ap.Radios = append(ap.Radios, r.WiFiRadio)
		}
		snap.WiFi = append(snap.WiFi, ap)
	}
}

// arubaRadioRow reads radio n; nil when it is off or its band can't be told.
func arubaRadioRow(w Walk, k string, n int) *arubaRadio {
	if s, ok := w[aiRadioStatus+"."+k].Number(); ok && s == 2 { // down
		return nil
	}
	ch, width := arubaChannel(w[aiRadioChannel+"."+k])
	band := model.BandOfChannel(ch)
	if band == "" || n > 1 { // a third radio can be 6 GHz, whose channel numbers look like the others'
		return nil
	}
	r := &arubaRadio{WiFiRadio: model.WiFiRadio{Band: band, Name: fmt.Sprintf("radio%d", n), Channel: ch, WidthMHz: width},
		mac: macNumber(macBytes(w[aiRadioMAC+"."+k].Bytes))}
	if p, ok := w[aiRadioTxPower+"."+k].Number(); ok && p > 0 && p <= 40 {
		r.TxPowerDBm = model.F(float64(p))
	}
	if x, ok := w[aiRadioNoise+"."+k].Number(); ok {
		if x > 0 { // some versions leave the minus out
			x = -x
		}
		if x <= -50 && x >= -120 {
			r.noise = int(x)
		}
	}
	if u, ok := w[aiRadioUtil64+"."+k].Number(); ok && u >= 0 && u <= 100 {
		r.UtilPct = model.F(float64(u))
	}
	if c, ok := w[aiRadioClientNum+"."+k].Number(); ok && c >= 0 {
		r.Clients, r.counted = int(c), true
	}
	return r
}

// arubaChannel reads aiRadioChannel: text on Instant 8 ("6", "36+", "44-", "100E", "36S": 20, 40, 40, 80 and 160 MHz),
// on older versions a number with the channel in its low byte. Width 0 = not known.
func arubaChannel(v Value) (channel, width int) {
	if n, ok := v.Number(); ok {
		return int(n & 0xff), 0
	}
	s := strings.TrimSpace(v.Text())
	num := strings.TrimRight(s, "+-ES")
	ch, err := strconv.Atoi(num)
	if err != nil || ch <= 0 {
		return 0, 0
	}
	switch s[len(num):] {
	case "":
		width = 20
	case "+", "-":
		width = 40
	case "E":
		width = 80
	case "S":
		width = 160
	}
	return ch, width
}

// radioOf is the radio a BSSID belongs to: each radio's BSSIDs count up from its own MAC, at most 16 of them.
func radioOf(radios []*arubaRadio, bssid string) *arubaRadio {
	b := macNumber(bssid)
	var best *arubaRadio
	for _, r := range radios {
		if b != 0 && r.mac != 0 && r.mac <= b && b < r.mac+16 && (best == nil || r.mac > best.mac) {
			best = r
		}
	}
	return best
}

// bssidMapper replaces BSSIDs so that a radio's still count up from its MAC: that is how a client's radio is found.
type bssidMapper struct {
	Mapper
	radios []*arubaRadio
}

func newBSSIDMapper(w Walk, m Mapper) bssidMapper {
	b := bssidMapper{Mapper: m}
	for _, v := range w.Column(aiRadioMAC) {
		if n := macNumber(macBytes(v.Bytes)); n != 0 {
			b.radios = append(b.radios, &arubaRadio{mac: n})
		}
	}
	return b
}

// MAC gives each radio 16 fakes in a row, in the half of the fakes' range that the mapper, which counts, doesn't reach.
func (b bssidMapper) MAC(real string) string {
	r := radioOf(b.radios, real)
	if r == nil {
		return b.Mapper.MAC(real)
	}
	base := fmt.Sprintf("%012x", r.mac)
	fake := macNumber(b.Mapper.MAC(macText(base)))
	n := 0x800000 | (fake&0x7ffff)<<4 | (macNumber(real) - r.mac)
	return macText(fmt.Sprintf("020000%06x", n))
}

// macText puts the colons in 12 hex digits.
func macText(h string) string {
	return strings.Join([]string{h[0:2], h[2:4], h[4:6], h[6:8], h[8:10], h[10:12]}, ":")
}

// arubaClient adds a client as an observed device and returns its key.
func arubaClient(snap *collector.Snapshot, w Walk, k, mac string) string {
	name := collector.HostName(w.Text(aiClientName + "." + k))
	d := model.Device{Key: "client:" + mac, Kind: model.KindClient, Name: name, NameRank: model.NameLease, Hostname: name,
		Status: model.StatusUp, Observed: true, Source: Kind}
	if ip := w[aiClientIP+"."+k].Str; ip != "" && ip != "0.0.0.0" {
		d.MgmtIP = ip
		snap.Addresses = append(snap.Addresses, model.Address{DeviceKey: d.Key, IP: ip, Source: Kind})
	}
	snap.Devices = append(snap.Devices, d)
	snap.Interfaces = append(snap.Interfaces, model.Interface{DeviceKey: d.Key, MAC: mac, Kind: model.IfWireless,
		OperUp: true, Source: Kind})
	return d.Key
}

// apIndex splits an index of an AP's MAC and a number.
func apIndex(idx string) (mac string, n int) {
	a := arcs(idx)
	if len(a) != 7 {
		return "", 0
	}
	return macFromArcs(a[:6]), a[6]
}

// macNumber is a MAC as a number (0 = none).
func macNumber(mac string) uint64 {
	n, err := strconv.ParseUint(strings.ReplaceAll(mac, ":", ""), 16, 64)
	if err != nil {
		return 0
	}
	return n
}
